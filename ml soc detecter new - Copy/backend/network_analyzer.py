"""Real Network Traffic Analysis

Captures and analyzes actual network traffic on the system.
Uses real threat intelligence APIs for detection.
"""
import os
import subprocess
import threading
import json
import time
from typing import Dict, Any, List
from collections import deque
from backend.threat_intel import threat_intel
from backend.utils.logger import setup_logger
import psutil
import socket
import ipaddress
import re

logger = setup_logger(__name__)


# NAT64 well-known prefix (RFC 6052)
_NAT64_PREFIX = ipaddress.IPv6Network('64:ff9b::/96')

def _extract_nat64_ipv4(ip_str: str):
    """If ip_str is a NAT64 IPv6 address (64:ff9b::/96), return the embedded IPv4 string.
    Otherwise return None."""
    try:
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv6Address) and addr in _NAT64_PREFIX:
            # Last 32 bits contain the IPv4 address
            v4_int = int(addr) & 0xFFFFFFFF
            return str(ipaddress.IPv4Address(v4_int))
    except Exception:
        pass
    return None


class NetworkAnalyzer:
    """Analyze real network traffic and connections"""
    
    def __init__(self):
        self.connections = []
        self.threats = deque(maxlen=100)  # Keep last 100 threat events
        self.lock = threading.Lock()
        self.dns_cache = {}  # Cache DNS lookups to avoid repeated slow lookups
        self.ip_check_cache = {}  # Cache IP threat checks
        self.url_check_cache = {}  # Cache URL/domain threat checks with TTL
        self.ip_reputation_cache = {}  # Cache IP reputation checks with TTL
        self._dns_table = {}  # Full IP->domain table from Windows DNS cache
        self._dns_table_expires = 0
        self._THREAT_CACHE_TTL = 120  # Cache malicious results for 2 minutes
        self._CLEAN_CACHE_TTL = 300  # Cache clean results for 5 min (benign domains rarely change)
        self._recent_browser_ips = {}  # ip -> {port, process, last_seen} - persists across scan cycles
        self._previous_dns_domains = set()  # Track previously-seen DNS domains to detect new ones
        self._active_threat_domains = {}  # domain -> threat_info, persists while domain is in DNS cache
    
    # Browser process names - only count these when Target Monitor is running
    # So detection stops immediately when user closes the tab (browser connection drops)
    BROWSER_PROCESSES = ('chrome', 'firefox', 'msedge', 'opera', 'brave', 'safari')

    def get_active_connections(self, exclude_self: bool = False, browsers_only: bool = False) -> List[Dict[str, Any]]:
        """Get all active network connections on the system.
        exclude_self: when True, skip connections from our process.
        browsers_only: when True, only include connections from browser processes (Chrome, Firefox, etc).
        """
        try:
            connections = psutil.net_connections(kind='inet')
            result = []
            
            # Include ESTABLISHED + recently-closed states to catch short-lived page loads
            active_states = ['ESTABLISHED', 'SYN_SENT', 'SYN_RECV', 'CLOSE_WAIT', 'TIME_WAIT']
            
            our_pid = os.getpid() if exclude_self else None
            
            for conn in connections:
                skip = our_pid is not None and (conn.pid or -1) == our_pid
                if conn.raddr and conn.status in active_states and not skip:
                    try:
                        remote_ip = conn.raddr[0]
                        remote_port = conn.raddr[1]
                        status = conn.status
                        
                        # Get process name
                        try:
                            process = psutil.Process(conn.pid)
                            process_name = process.name()
                        except:
                            process_name = "unknown"
                        
                        # When Target Monitor is running: only count browser connections
                        # Our monitor (Python) won't match - detection stops when user closes tab
                        if browsers_only:
                            proc_lower = (process_name or "").lower()
                            if not any(b in proc_lower for b in self.BROWSER_PROCESSES):
                                continue
                        
                        result.append({
                            'remote_ip': remote_ip,
                            'remote_port': remote_port,
                            'status': status,
                            'process': process_name,
                            'pid': conn.pid
                        })
                    except:
                        pass
            
            # Log connection summary for debugging
            if result:
                port_80_count = sum(1 for c in result if c['remote_port'] == 80)
                port_443_count = sum(1 for c in result if c['remote_port'] == 443)
                logger.debug(f"[CONNECTIONS] Total: {len(result)}, HTTP(80): {port_80_count}, HTTPS(443): {port_443_count}")
            
            return result
        except Exception as e:
            logger.warning(f"Failed to get connections: {e}")
            return []

    def resolve_domain(self, ip: str) -> str | None:
        """Resolve a domain name for an IP address.
        
        Tries multiple strategies:
        1. Per-IP cache (5-min TTL)
        2. Standard reverse DNS (gethostbyaddr)
        3. Windows DNS cache table (built once, cached 30s)
        4. Shodan InternetDB hostname lookup (free, no key)
        """
        now = time.time()
        cached = self.dns_cache.get(ip)
        if cached and cached.get('expires', 0) > now:
            return cached.get('domain')

        domain = None
        
        # Strategy 1: Windows DNS cache table (fast — built once, cached 5s)
        # This is the primary and fastest source; covers all recently-visited domains.
        dns_table = self._build_dns_table()
        domains_list = dns_table.get(ip, [])
        if domains_list:
            domain = min(domains_list, key=len)
            logger.debug(f"[DNS] Resolved {ip} -> {domain} via Windows DNS cache ({len(domains_list)} domains)")

        # Strategy 2: Standard reverse DNS (only for IPv4 — IPv6 reverse DNS blocks ~10s per lookup)
        if not domain and ':' not in ip:
            try:
                domain = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass

        self.dns_cache[ip] = {
            'domain': domain,
            'expires': now + 300  # 5-minute TTL
        }
        return domain

    def _build_dns_table(self) -> dict:
        """Build IP->domains lookup table from Windows DNS cache.
        
        Runs 'ipconfig /displaydns' ONCE and caches the result for 5 seconds.
        Stores ALL domains for each IP to improve malicious site detection.
        """
        now = time.time()
        if self._dns_table and self._dns_table_expires > now:
            return self._dns_table
        
        table = {}  # IP -> list of domains
        try:
            result = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0 and result.stdout:
                current_domain = None
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if "Record Name" in line:
                        parts = line.split(":", 1)
                        current_domain = parts[1].strip() if len(parts) > 1 else None
                    elif current_domain and ("A (Host) Record" in line or "AAAA" in line):
                        parts = line.split(":", 1)
                        resolved_ip = parts[1].strip() if len(parts) > 1 else ""
                        if resolved_ip and current_domain:
                            # Skip entries where the 'domain' is just an IP
                            if not re.match(r"^\d+\.\d+\.\d+\.\d+$", current_domain):
                                clean = current_domain.rstrip('.')
                                if resolved_ip not in table:
                                    table[resolved_ip] = []
                                if clean not in table[resolved_ip]:
                                    table[resolved_ip].append(clean)
        except Exception as e:
            logger.debug(f"Failed to build DNS table: {e}")
        
        self._dns_table = table
        self._dns_table_expires = now + 5  # 5-second cache for faster detection
        if table:
            total_domains = sum(len(v) for v in table.values())
            logger.debug(f"[DNS TABLE] Built with {len(table)} IPs, {total_domains} domain entries")
        return table
    
    def check_connection_threat(self, conn: Dict[str, Any]) -> Dict[str, Any] | None:
        """Check if a connection is to a malicious IP/host"""
        try:
            remote_ip = conn['remote_ip']
            remote_port = conn['remote_port']
            
            # Handle NAT64 addresses - extract embedded IPv4
            check_ip = remote_ip
            nat64_v4 = _extract_nat64_ipv4(remote_ip)
            if nat64_v4:
                check_ip = nat64_v4
            
            # Skip localhost and non-external addresses
            try:
                ip_obj = ipaddress.ip_address(check_ip)
                if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
                    return None
                if ip_obj.is_reserved and not nat64_v4:
                    return None
            except Exception:
                if check_ip in ['127.0.0.1', '::1', 'localhost']:
                    return None
            
            # Check threat intel for IP reputation
            intel_result = threat_intel.check_ip_reputation(check_ip)
            
            if intel_result['is_malicious']:
                threat_info = {
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'type': 'Malicious_Connection',
                    'ip': remote_ip,
                    'port': remote_port,
                    'process': conn['process'],
                    'threat_type': intel_result['threat_type'],
                    'confidence': intel_result['confidence'],
                    'details': f"{conn['process']} connecting to {remote_ip}:{remote_port}"
                }
                return threat_info
        except Exception as e:
            logger.debug(f"Threat check failed: {e}")
        
        return None
    
    def check_http_domains(self) -> Dict[str, Any]:
        """Check if any HTTP/HTTPS domains (ports 80, 443) are malicious - optimized for speed"""
        results = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'malicious_domains': [],
            'total_domain_threats': 0
        }
        
        try:
            connections = self.get_active_connections()
            checked_ips = set()  # Avoid checking same IP twice
            active_ips = set()   # Track currently active IPs
            
            for conn in connections:
                remote_ip = conn['remote_ip']
                remote_port = conn['remote_port']
                
                # Handle NAT64 addresses - extract embedded IPv4
                check_ip = remote_ip
                nat64_v4 = _extract_nat64_ipv4(remote_ip)
                if nat64_v4:
                    check_ip = nat64_v4
                
                # Skip localhost and private/reserved addresses to avoid false positives
                try:
                    ip_obj = ipaddress.ip_address(check_ip)
                    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
                        continue
                    if ip_obj.is_reserved and not nat64_v4:
                        continue
                except Exception:
                    # Fallback: skip obvious localhost names
                    if check_ip in ['127.0.0.1', '::1', 'localhost']:
                        continue
                
                # Only check HTTP (80) and HTTPS (443) - skip others for speed
                if remote_port not in [80, 443] or check_ip in checked_ips:
                    continue
                    
                checked_ips.add(check_ip)
                active_ips.add(f"{check_ip}:{remote_port}")  # Track active connections
                
                # Try reverse DNS to map IP to a domain for better URL reputation checks
                domain = self.resolve_domain(check_ip) or check_ip
                
                # Quick URL reputation check (URLhaus only, no timeout delays)
                url = f"{'https' if remote_port == 443 else 'http'}://{domain}"
                url_result = threat_intel.check_url_reputation(url)
                
                if url_result['is_malicious']:
                    threat_info = {
                        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                        'type': 'Malicious_Domain',
                        'domain': domain,
                        'ip': remote_ip,
                        'port': remote_port,
                        'process': conn['process'],
                        'threat_type': url_result['threat_type'],
                        'confidence': url_result['confidence'],
                        'url': url,
                        'details': f"{conn['process']} accessing malicious site: {domain}"
                    }
                    results['malicious_domains'].append(threat_info)
                    self.threats.append(threat_info)
                    logger.warning(f"[CRITICAL] MALICIOUS DOMAIN DETECTED: {domain} via {conn['process']}")
            
            # Clean up cache for connections that are no longer active
            for cache_key in list(self.ip_check_cache.keys()):
                if cache_key not in active_ips:
                    del self.ip_check_cache[cache_key]
        
        except Exception as e:
            logger.debug(f"Domain check failed: {e}")
        
        results['total_domain_threats'] = len(results['malicious_domains'])
        return results
    
    def get_suspicious_processes(self) -> List[Dict[str, Any]]:
        """Check for suspicious processes"""
        suspicious = []
        
        # Known suspicious process names/behaviors
        suspicious_indicators = [
            'mimikatz',
            'psexec',
            'nmap',
            'masscan',
            'metasploit',
            'backdoor',
            'trojan',
            'ransomware'
        ]
        
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    proc_name = proc.info['name'].lower()
                    cmdline = ' '.join(proc.info['cmdline'] or []).lower()
                    
                    # Check for suspicious names or command lines
                    for indicator in suspicious_indicators:
                        if indicator in proc_name or indicator in cmdline:
                            suspicious.append({
                                'pid': proc.info['pid'],
                                'name': proc_name,
                                'indicator': indicator,
                                'cmdline': ' '.join(proc.info['cmdline'] or [])[:100]
                            })
                            break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception as e:
            logger.warning(f"Process scan failed: {e}")
        
        return suspicious
    
    def _resolve_ip_for_scan(self, raw_ip: str, port: int) -> tuple:
        """Resolve a connection IP to the actual checkable IPv4 and all its domains.
        
        Handles:
        - NAT64 IPv6 addresses (64:ff9b::/96) -> extracts embedded IPv4
        - Regular IPv4/IPv6 -> returned as-is
        - Looks up domains from DNS table for BOTH the raw IP and any extracted IPv4
        
        Returns: (check_ip, all_domains, should_skip)
        """
        check_ip = raw_ip
        should_skip = False
        
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
            
            # NAT64 special handling - extract the embedded IPv4
            nat64_v4 = _extract_nat64_ipv4(raw_ip)
            if nat64_v4:
                check_ip = nat64_v4
                logger.debug(f"[NAT64] {raw_ip} -> extracted IPv4 {nat64_v4}")
                # Re-check the extracted IPv4
                ip_obj = ipaddress.ip_address(nat64_v4)
            
            # Skip truly private/local addresses
            if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
                should_skip = True
            # For 'reserved' IPs: only skip if NOT a NAT64 extraction
            elif ip_obj.is_reserved and not nat64_v4:
                should_skip = True
        except Exception:
            if raw_ip in ['127.0.0.1', '::1', 'localhost']:
                should_skip = True
        
        if should_skip:
            return check_ip, [], True
        
        # Collect domains from DNS table for BOTH the original IPv6 and extracted IPv4
        dns_table = self._build_dns_table()
        all_domains = []
        for lookup_ip in set([raw_ip, check_ip]):
            for d in dns_table.get(lookup_ip, []):
                if d not in all_domains:
                    all_domains.append(d)
        
        # NOTE: Reverse DNS (socket.gethostbyaddr) intentionally omitted — it blocks
        # 4-10s per IPv4 lookup with no useful hostname for threat detection.
        # The Windows DNS table already covers all recently-visited domain names.
        
        return check_ip, all_domains, False

    def _bg_urlhaus_check(self, dom: str, cache_key: str, ts: float):
        """Background thread: full URLhaus check to pre-warm cache for future cycles."""
        try:
            result = threat_intel.check_url_reputation(f"http://{dom}", quick_only=True)
            ttl = self._THREAT_CACHE_TTL if result.get('is_malicious') else self._CLEAN_CACHE_TTL
            self.url_check_cache[cache_key] = {
                'result': result,
                'expires': ts + ttl,
                'domain': dom
            }
            if result.get('is_malicious'):
                logger.warning(f"[DNS BG] URLhaus confirmed malicious: {dom} ({result.get('threat_type')})")
        except Exception as e:
            logger.debug(f"[DNS BG] URLhaus check failed for {dom}: {e}")

    def _scan_dns_for_new_domains(self, now: float, active_ips: set[str] | None = None) -> List[Dict[str, Any]]:
        """Proactively scan the Windows DNS cache for newly-resolved domains.
        
        This catches sites the browser visits even if the TCP connection is already
        closed by the time the scan runs.  Every domain that appears in the DNS cache
        (and wasn't there before) gets checked against threat intelligence.
        
        Uses heuristic_only=True to avoid slow HTTP content fetching.
        
        Args:
            now: current timestamp
            active_ips: set of IPs that have active/recent browser connections.
                        DNS threats are ONLY reported if their IP is in this set.
                        This ensures closing a browser tab stops detection.
        """
        threats = []
        
        try:
            dns_table = self._build_dns_table()
        except Exception as e:
            logger.debug(f"DNS table build failed: {e}")
            return threats
        
        if active_ips is None:
            active_ips = set()
        
        # Collect all current domains from DNS table
        current_domains = {}  # domain -> ip
        for ip, domains in dns_table.items():
            for domain in domains:
                dl = domain.lower()
                # Skip obvious system/CDN/infrastructure domains (no need to check these)
                if any(skip in dl for skip in [
                    'microsoft.com', '.microsoft', 'windows.com', 'msedge.net', 'bing.com',
                    'office.com', 'live.com', 'outlook.com', 'azure.com',
                    'akamai', 'akadns.net', 'cloudfront', 'googleapis', 'gstatic',
                    'google.com', 'googlevideo', 'youtube.com', 'ytimg',
                    'mozilla.', 'firefox.', 'opera.com',
                    'apple.com', 'icloud.com', 'brave.com',
                    'github.com', 'vscode', '.local', 'docker',
                    'windowsupdate', 'digicert', 'verisign', 'symantec',
                    'shodan.io', 'fbcdn.net', 'facebook.com', 'fb.com',
                    'instagram.com', 'whatsapp.net', 'whatsapp.com',
                    'netflix.com', 'nflxvideo', 'spotify.com',
                    'amazonaws.com', 'azureedge.net', 'cloudflare',
                    'trafficmanager.net', 'edgekey.net', 'edgesuite.net',
                    'msn.com', 'skype.com', 'teams.microsoft',
                    'nvidia.com', 'steam', 'valve',
                    'msftconnecttest.com', 'msftncsi.com', 'windowsazure.com',
                ]):
                    continue
                current_domains[dl] = ip
        
        # Check at most 8 domains per cycle so URLhaus calls stay fast
        _MAX_DNS_CHECKS = 8

        # Check ALL non-safe domains from the DNS cache — they were recently resolved
        # (visited) by this machine. No active-connection requirement needed because
        # HTTPS connections close in milliseconds and the browser routes through the proxy.
        domains_to_check = list(current_domains.items())[:_MAX_DNS_CHECKS]

        logger.info(f"[DNS MONITOR] DNS domains to check: {len(domains_to_check)} (total in cache after filter: {len(current_domains)})")

        # Phase 1: instant heuristic check (no network — zero latency)
        # Phase 2: launch background URLhaus check for uncached domains (pre-warms cache for next cycle)
        for domain, ip in domains_to_check:
            cache_key = f"dns:{domain}"
            cached = self.url_check_cache.get(cache_key)
            if cached and cached['expires'] > now:
                url_check = cached['result']
            else:
                # Instant heuristic-only check (returns in microseconds)
                url_http = f"http://{domain}"
                url_check = threat_intel.check_url_reputation(url_http, heuristic_only=True)
                if url_check.get('is_malicious'):
                    # Heuristic caught it — cache immediately
                    self.url_check_cache[cache_key] = {
                        'result': url_check,
                        'expires': now + self._THREAT_CACHE_TTL,
                        'domain': domain
                    }
                else:
                    # Heuristic says clean — fire background URLhaus check to pre-warm cache
                    # Next cycle will return the URLhaus result from cache instantly
                    t = threading.Thread(
                        target=self._bg_urlhaus_check,
                        args=(domain, cache_key, now),
                        daemon=True
                    )
                    t.start()
            
            if url_check.get('is_malicious', False):
                # Only report this DNS threat if the domain's IP is currently active
                # (proxy process is connected to it). When the browser tab closes,
                # the proxy drops the TCP connection within ~2s → threat auto-clears.
                if active_ips and ip not in active_ips:
                    logger.debug(f"[DNS MONITOR] {domain} is malicious but IP {ip} not in active connections — skipping (tab likely closed)")
                    continue
                logger.warning(f"[DNS THREAT] Malicious domain in DNS cache: {domain} (IP: {ip})")
                threat_info = {
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'type': url_check.get('threat_type', 'MaliciousDomain'),
                    'domain': domain,
                    'ip': ip,
                    'port': 80,
                    'process': 'browser',
                    'threat_type': url_check.get('threat_type', 'MaliciousDomain'),
                    'confidence': url_check.get('confidence', 0.85),
                    'details': url_check.get('details', f'Malicious domain detected via DNS: {domain}')
                }
                threats.append(threat_info)
                self._active_threat_domains[domain] = threat_info
        
        # Clean up active threat tracker: remove domains no longer in DNS cache
        for domain in list(self._active_threat_domains.keys()):
            if domain not in current_domains:
                del self._active_threat_domains[domain]
                logger.debug(f"[DNS MONITOR] Stopped tracking {domain} — left DNS cache")
        
        return threats

    def scan_system(self, exclude_self: bool = False, browsers_only: bool = False) -> Dict[str, Any]:
        """Ultra-fast system threat scan - uses cached threat lookups for real-time speed.
        exclude_self: when True, skip our process connections (Target Monitor creates its own).
        Tracks recently-seen browser connections across scan cycles so short-lived page loads
        are still checked even after the TCP connection closes.
        Returns total connections checked and per-threat details for accurate frontend counting.
        """
        results = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'malicious_connections': [],
            'suspicious_processes': [],
            'malicious_domains': [],
            'total_threats': 0,
            'connections_checked': 0,
            'threat_level': 'CLEAN'
        }
        
        try:
            connections = self.get_active_connections(exclude_self=exclude_self, browsers_only=browsers_only)
            
            logger.debug(f"[SCAN] Found {len(connections)} active connections")
            
            now = time.time()
            _MEMORY_WINDOW = 3  # Remember browser IPs for 3 seconds — fast clear when tab closes
            
            # Update connection memory with current live connections
            for conn in connections:
                ip = conn['remote_ip']
                self._recent_browser_ips[ip] = {
                    'port': conn['remote_port'],
                    'process': conn.get('process', 'unknown'),
                    'last_seen': now
                }
            
            # Build the set of IPs to check: live connections + recently-seen IPs
            ips_to_check = {}
            for conn in connections:
                ip = conn['remote_ip']
                if ip not in ips_to_check:
                    ips_to_check[ip] = {'port': conn['remote_port'], 'process': conn.get('process', 'unknown')}
            
            # Add recently-seen IPs that are still within the memory window
            for ip, info in list(self._recent_browser_ips.items()):
                if now - info['last_seen'] > _MEMORY_WINDOW:
                    del self._recent_browser_ips[ip]  # Expired
                elif ip not in ips_to_check:
                    ips_to_check[ip] = {'port': info['port'], 'process': info['process']}
            
            checked_ips = set()  # Avoid checking same resolved IP twice
            connections_checked = 0
            
            # Known-safe domain patterns - skip threat checks for these (speed optimization)
            _SAFE_DOMAIN_PATTERNS = [
                'microsoft.com', 'windows.com', 'msedge.net', 'bing.com',
                'office.com', 'live.com', 'outlook.com', 'azure.com',
                'akamai', 'akadns.net', 'cloudfront', 'googleapis', 'gstatic',
                'google.com', 'googlevideo', 'youtube.com', 'ytimg',
                'mozilla.', 'firefox.', 'opera.com',
                'apple.com', 'icloud.com', 'brave.com',
                'github.com', 'vscode', 'docker',
                'windowsupdate', 'digicert', 'verisign', 'symantec',
                'fbcdn.net', 'facebook.com', 'fb.com',
                'instagram.com', 'whatsapp.net', 'whatsapp.com',
                'netflix.com', 'nflxvideo', 'spotify.com',
                'amazonaws.com', 'azureedge.net', 'cloudflare',
                'trafficmanager.net', 'edgekey.net', 'edgesuite.net',
                'msn.com', 'skype.com', 'teams.microsoft',
                'nvidia.com', 'steam', 'valve',
            ]
            # Known-safe IPv6 prefixes (Microsoft Azure, Google, Meta CDN, Cloudflare)
            _SAFE_IPv6_PREFIXES = (
                '2603:',    # Microsoft Azure / Office 365
                '2620:1ec:', # Microsoft
                '2a03:2880:', # Meta / Facebook CDN
                '2a00:1450:', # Google
                '2607:f8b0:', # Google
                '2606:4700:', # Cloudflare
                '2400:cb00:', # Cloudflare
                '2804:',    # Various CDNs
                '240b:',    # Various CDNs
            )
            
            for raw_ip, conn_info in ips_to_check.items():
                port = conn_info['port']
                process_name = conn_info['process']
                
                # Resolve IP (handles NAT64, DNS lookup, skip check)
                check_ip, all_domains, should_skip = self._resolve_ip_for_scan(raw_ip, port)
                
                if should_skip:
                    continue
                
                # Skip known-safe IPv6 addresses that didn't resolve to a domain
                # (Microsoft/Google/Meta/Cloudflare CDN IPv6 blocks are never malicious)
                if not all_domains and ':' in check_ip and check_ip.lower().startswith(_SAFE_IPv6_PREFIXES):
                    continue
                
                # De-duplicate by resolved IP within one cycle
                if check_ip in checked_ips:
                    continue
                checked_ips.add(check_ip)
                connections_checked += 1
                
                threat_found = None
                
                # Check 1: Check URL reputation for HTTP/HTTPS web traffic
                # Check ALL domains associated with this IP
                if port in [80, 443]:
                    scheme = 'https' if port == 443 else 'http'
                    
                    # If no domains resolved and the IP is IPv6, skip URL rep check
                    # (raw IPv6 addresses in URLhaus return nothing useful and cost 2s each)
                    if not all_domains and ':' in check_ip:
                        pass  # Fall through to IP reputation check only
                    elif not all_domains:
                        all_domains = [check_ip]  # IPv4 with no domain: check IP as URL
                    
                    # Skip known-safe infrastructure domains (major speed gain)
                    domains_to_check = []
                    for d in all_domains[:8]:
                        dl = d.lower()
                        if not any(safe in dl for safe in _SAFE_DOMAIN_PATTERNS):
                            domains_to_check.append(d)
                    
                    if not domains_to_check and all_domains:
                        # All domains are safe - skip this IP entirely
                        continue
                    elif not domains_to_check and ':' not in check_ip:
                        # IPv4 with no domain: fall back to checking raw IP
                        domains_to_check = [check_ip]
                    elif not domains_to_check:
                        # IPv6 with no resolved domain: skip URL check entirely
                        # (URLhaus has no useful results for raw IPv6, and it costs 2s)
                        pass
                    
                    for check_domain in domains_to_check:
                        cache_key = f"url:{check_domain}:{port}"
                        cached = self.url_check_cache.get(cache_key)
                        if cached and cached['expires'] > now:
                            url_check = cached['result']
                        else:
                            # Instant heuristic check (no network)
                            url = f"{scheme}://{check_domain}"
                            url_check = threat_intel.check_url_reputation(url, heuristic_only=True)
                            if url_check.get('is_malicious'):
                                # Heuristic hit — cache and alert immediately
                                self.url_check_cache[cache_key] = {
                                    'result': url_check,
                                    'expires': now + self._THREAT_CACHE_TTL,
                                    'domain': check_domain
                                }
                            else:
                                # Queue background URLhaus check to pre-warm cache for next cycle
                                threading.Thread(target=self._bg_url_check, args=(check_domain, cache_key, now, scheme), daemon=True).start()
                                url_check = {'is_malicious': False}  # No result yet — cache pre-warming in background
                        
                        if url_check.get('is_malicious', False):
                            logger.warning(f"[THREAT] Malicious URL detected: {check_domain} (IP: {check_ip}, raw: {raw_ip}) - {url_check.get('threat_type')}")
                            threat_found = {
                                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                                'type': url_check.get('threat_type', 'MaliciousURL'),
                                'domain': check_domain,
                                'ip': check_ip,
                                'port': port,
                                'process': process_name,
                                'threat_type': url_check.get('threat_type', 'MaliciousURL'),
                                'confidence': url_check.get('confidence', 0.85),
                                'details': url_check.get('details', f'Malicious site: {check_domain}:{port}')
                            }
                            break  # Stop checking once one domain is flagged
                
                # Check 2: Check IP reputation against threat intelligence databases (CACHED)
                if not threat_found:
                    # Skip IP rep for known-safe IPv6 prefixes (never malicious, Shodan is slow)
                    _skip_ip_rep = ':' in check_ip and check_ip.lower().startswith(_SAFE_IPv6_PREFIXES)
                    
                    if _skip_ip_rep:
                        ip_check = {'is_malicious': False}
                    else:
                        cached_ip = self.ip_reputation_cache.get(check_ip)
                        if cached_ip and cached_ip['expires'] > now:
                            ip_check = cached_ip['result']
                        else:
                            # Background thread: Shodan/AbuseIPDB check — pre-warms cache for next cycle
                            threading.Thread(target=self._bg_ip_check, args=(check_ip, now), daemon=True).start()
                            ip_check = {'is_malicious': False}  # No result yet — will be cached next cycle
                    
                    if ip_check.get('is_malicious', False):
                        domain_label = all_domains[0] if all_domains else check_ip
                        threat_found = {
                            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                            'type': ip_check.get('threat_type', 'MaliciousIP'),
                            'domain': domain_label,
                            'ip': check_ip,
                            'port': port,
                            'process': process_name,
                            'threat_type': ip_check.get('threat_type', 'MaliciousIP'),
                            'confidence': ip_check.get('confidence', 0.85),
                            'details': f'{process_name} connected to malicious IP: {check_ip}:{port}'
                        }
                
                if threat_found:
                    results['malicious_domains'].append(threat_found)
            
            # ---- DNS-BASED PROACTIVE SCAN ----
            # Check ALL domains in DNS cache for threats (catches sites even when
            # TCP connection already closed after page load)
            all_active_ips = set()
            for raw_ip in ips_to_check:
                all_active_ips.add(raw_ip)
                nat64_v4 = _extract_nat64_ipv4(raw_ip)
                if nat64_v4:
                    all_active_ips.add(nat64_v4)

            # Also collect ALL process connections (not just browsers) so the proxy
            # process's TCP connections to actual remote servers are included.
            # When a browser tab closes the proxy drops its connection within seconds,
            # so this gives us a fast "tab closed" signal via the proxy's live IPs.
            try:
                all_proc_conns = self.get_active_connections(exclude_self=False, browsers_only=False)
                for conn in all_proc_conns:
                    rip = conn.get('remote_ip', '')
                    if rip and not rip.startswith('127.') and rip != '::1' \
                            and not rip.startswith('0.') and not rip.startswith('169.254') \
                            and not rip.startswith('fe80'):
                        all_active_ips.add(rip)
                        nat64_v4 = _extract_nat64_ipv4(rip)
                        if nat64_v4:
                            all_active_ips.add(nat64_v4)
            except Exception:
                pass
            
            try:
                dns_threats = self._scan_dns_for_new_domains(now, active_ips=all_active_ips)
                for dt in dns_threats:
                    # Avoid duplicates (same domain already caught via connection scan)
                    if not any(t['domain'] == dt['domain'] for t in results['malicious_domains']):
                        results['malicious_domains'].append(dt)
            except Exception as e:
                logger.debug(f"DNS proactive scan failed (non-fatal): {e}")
            
            # Evict expired cache entries periodically
            if len(self.url_check_cache) > 200:
                self.url_check_cache = {k: v for k, v in self.url_check_cache.items() if v['expires'] > now}
            if len(self.ip_reputation_cache) > 200:
                self.ip_reputation_cache = {k: v for k, v in self.ip_reputation_cache.items() if v['expires'] > now}
            
            # Calculate threat level based on CURRENTLY ACTIVE connections ONLY
            total_threats = len(results['malicious_domains'])
            results['total_threats'] = total_threats
            results['connections_checked'] = connections_checked
            
            if total_threats > 0:
                results['threat_level'] = 'HIGH'
                logger.warning(f"[SCAN RESULT] {total_threats} THREATS DETECTED!")
            else:
                results['threat_level'] = 'CLEAN'
                logger.debug(f"[SCAN RESULT] System clean - {connections_checked} connections checked")
            
        except Exception as e:
            logger.error(f"Quick scan failed: {e}")
        
        return results


    def _bg_url_check(self, dom: str, ck: str, ts: float, sc: str):
        """Background thread: URLhaus check for URL."""
        try:
            res = threat_intel.check_url_reputation(f"{sc}://{dom}", quick_only=True)
            ttl = self._THREAT_CACHE_TTL if res.get('is_malicious') else self._CLEAN_CACHE_TTL
            self.url_check_cache[ck] = {'result': res, 'expires': ts + ttl, 'domain': dom}
            if res.get('is_malicious'):
                logger.warning(f"[URL BG] URLhaus flagged: {dom} ({res.get('threat_type')})")
        except Exception as e:
            logger.debug(f"[URL BG] URLhaus failed for {dom}: {e}")

    def _bg_ip_check(self, cip: str, ts: float):
        """Background thread: IP reputation check."""
        try:
            res = threat_intel.check_ip_reputation(cip)
            ttl = self._THREAT_CACHE_TTL if res.get('is_malicious') else self._CLEAN_CACHE_TTL
            self.ip_reputation_cache[cip] = {'result': res, 'expires': ts + ttl}
            if res.get('is_malicious'):
                logger.warning(f"[IP BG] IP reputation flagged: {cip} ({res.get('threat_type')})")
        except Exception as e:
            logger.debug(f"[IP BG] IP rep failed for {cip}: {e}")


# Global network analyzer
network_analyzer = NetworkAnalyzer()
