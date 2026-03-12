"""Real Threat Intelligence Integration

Uses free threat intelligence APIs to check for actual known malware/threats:
- URLhaus API (free, no key required) - checks for malicious URLs
- AbuseIPDB (free tier, requires key) - checks for malicious IPs
- Shodan InternetDB (free, no key) - checks IP reputation & hostnames
"""
import requests
import hashlib
import time
import re
from typing import Dict, Any, Tuple
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)


class ThreatIntel:
    """Check targets against real threat intelligence databases"""
    
    # Free APIs that don't require authentication
    URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
    URLHAUS_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
    ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2/check"
    
    # Optional: Add your own API keys for better detection
    ABUSEIPDB_KEY = None  # Set via environment variable
    
    # Shodan InternetDB (free, no API key needed)
    SHODAN_INTERNETDB_API = "https://internetdb.shodan.io/"
    
    # Known suspicious TLDs commonly abused by phishing/malware
    SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.buzz',
                       '.club', '.work', '.date', '.racing', '.download', '.stream',
                       '.gdn', '.bid', '.loan', '.win', '.review', '.accountant'}
    
    # Brand names commonly impersonated in phishing attacks
    PHISHING_BRANDS = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix',
                       'facebook', 'instagram', 'whatsapp', 'bankofamerica', 'chase',
                       'wellsfargo', 'citibank', 'usps', 'fedex', 'dhl', 'dropbox',
                       'outlook', 'office365', 'linkedin', 'twitter', 'steam', 'ebay']
    
    # Known malicious keyword patterns in domains
    MALICIOUS_DOMAIN_KEYWORDS = [
        'phishing', 'malware', 'ransomware', 'trojan', 'virus', 'worm',
        'backdoor', 'exploit', 'payload', 'c2server', 'botnet',
        'keylogger', 'spyware', 'rootkit', 'cryptominer', 'stealer',
        'fakealert', 'scam', 'phish'
    ]
    
    # Trusted infrastructure domains that legitimately host brand-name assets
    # (e.g. fbcdn.net hosts WhatsApp assets because Meta owns both)
    TRUSTED_INFRA_SUFFIXES = [
        'fbcdn.net', 'akamaihd.net', 'akamai.net', 'akadns.net',
        'cloudflare.com', 'cloudfront.net', 'azurewebsites.net',
        'azure.com', 'azureedge.net', 'trafficmanager.net',
        'amazonaws.com', 'googleapis.com', 'gstatic.com',
        'googleusercontent.com', 'googlevideo.com', 'ytimg.com',
        'cdn.', 'edgekey.net', 'edgesuite.net', 'edgecastcdn.net',
        'fastly.net', 'stackpathdns.com', 'stackpathcdn.com',
        'cdn77.org', 'hwcdn.net', 'llnwd.net', 'lldns.net',
        'msecnd.net', 'vo.msecnd.net', 'aspnetcdn.com',
        'office.com', 'office365.com', 'officeppe.net',
        'sharepoint.com', 'onedrive.com', 'onenote.com',
        # Microsoft .microsoft TLD (cloud.microsoft, svc.cloud.microsoft, etc.)
        'cloud.microsoft', '.microsoft',
        'windowsazure.com', 'msftconnecttest.com', 'msftncsi.com',
    ]
    
    # Known intentionally-vulnerable and pentest/test domains
    KNOWN_VULNERABLE_DOMAINS = [
        # Acunetix vulnerable test sites
        'testphp.vulnweb.com',
        'testasp.vulnweb.com',
        'testaspnet.vulnweb.com',
        'testhtml5.vulnweb.com',
        'rest.vulnweb.com',
        'vulnweb.com',
        # OWASP / security training
        'hack-yourself-first.com',
        'zero.webappsecurity.com',
        'juice-shop.herokuapp.com',
        'demo.testfire.net',
        'crackme.cenzic.com',
        'google-gruyere.appspot.com',
        'overthewire.org',
        'pentesterlab.com',
        'hackthissite.org',
        'root-me.org',
        'tryhackme.com',
        'hackthebox.com',
        'hackthebox.eu',
        'webscantest.com',
        'dvwa.co.uk',
        'notsosecure.com',
        # Common malware/phishing test sites
        'wicar.org',
        'eicar.org',
        'malware.testing.google.test',
        'badssl.com',
        'expired.badssl.com',
        'wrong.host.badssl.com',
        'self-signed.badssl.com',
        'untrusted-root.badssl.com',
        'revoked.badssl.com',
        # Anti-malware test sites
        'amtso.org',
        'redir.eset.com',
        # Known malicious demo sites used in demos/training
        'malicious.com',
        'malware-traffic-analysis.net',
        'any.run',
        'app.any.run',
    ]
    
    # Patterns in domain names that indicate vulnerability testing / hacking sites
    VULN_DOMAIN_KEYWORDS = [
        'vulnweb', 'vulnerab', 'hackme', 'hackthis', 'pentest',
        'sqli', 'xsstrike', 'testfire', 'crackme', 'hackyour',
        'dvwa', 'bwapp', 'webgoat', 'mutillidae', 'gruyere',
        'maliciou', 'eicar', 'wicar', 'badssl', 'malware-traffic',
        'hackthebox', 'tryhackme', 'ctf.', 'pwn.', 'exploit.',
    ]
    
    @staticmethod
    def check_url_reputation(url: str, quick_only: bool = False, heuristic_only: bool = False) -> Dict[str, Any]:
        """Check URL against URLhaus malware database (FREE - no auth needed)
        
        Args:
            url: The URL to check
            quick_only: If True, skip slow Layer 3 content analysis (HTTP fetch).
                        Use for bulk DNS scanning where speed matters.
            heuristic_only: If True, skip ALL network calls (URLhaus, content fetch).
                           Only use instant heuristic checks (Layers 0 and 2).
                           Use for high-volume DNS cache scanning.
        
        Returns:
            {
                'is_malicious': bool,
                'threat_type': str,
                'source': str,
                'confidence': float
            }
        """
        try:
            # Extract domain from URL
            domain = url.split('://')[1].split('/')[0] if '://' in url else url
            # Strip port if present
            if ':' in domain and not domain.startswith('['):
                domain = domain.split(':')[0]
            scheme = url.split('://')[0].lower() if '://' in url else 'http'
            full_url = url if '://' in url else f'http://{url}'
            domain_lower = domain.lower()
            
            # Skip private/local addresses - never flag these
            _local = ['localhost', '.local', '127.0.0.1', '192.168.', '10.', '172.16.', '0.0.0.']
            if any(s in domain_lower for s in _local):
                return {
                    'is_malicious': False,
                    'threat_type': 'clean',
                    'source': 'Local',
                    'confidence': 0.0,
                    'details': 'Local/private address - skipped'
                }
            
            # ---- LAYER 0: Known vulnerable/pentest domains (instant match) ----
            if domain_lower in ThreatIntel.KNOWN_VULNERABLE_DOMAINS:
                logger.warning(f"[DETECTED] Known vulnerable test site: {domain}")
                return {
                    'is_malicious': True,
                    'threat_type': 'VulnerableTestSite',
                    'source': 'KnownVulnDB',
                    'confidence': 0.95,
                    'details': f'Known intentionally-vulnerable site: {domain}'
                }
            
            # Check for vulnerability-related keywords in domain
            for kw in ThreatIntel.VULN_DOMAIN_KEYWORDS:
                if kw in domain_lower:
                    logger.warning(f"[HEURISTIC] Vulnerability keyword '{kw}' in domain: {domain}")
                    return {
                        'is_malicious': True,
                        'threat_type': 'SuspiciousVulnSite',
                        'source': 'Heuristic',
                        'confidence': 0.90,
                        'details': f'Domain contains vulnerability/pentest keyword: {kw}'
                    }
            
            # ---- LAYER 2: Domain-based heuristic checks (instant, no network) ----
            
            # Check for known malicious keywords in domain name
            for kw in ThreatIntel.MALICIOUS_DOMAIN_KEYWORDS:
                if kw in domain_lower:
                    logger.warning(f"[HEURISTIC] Malicious keyword '{kw}' in domain: {domain}")
                    return {
                        'is_malicious': True,
                        'threat_type': 'SuspiciousDomain',
                        'source': 'Heuristic',
                        'confidence': 0.85,
                        'details': f'Domain contains known malicious keyword: {kw}'
                    }
            
            # Check for suspicious TLDs (commonly abused by phishing/malware)
            for tld in ThreatIntel.SUSPICIOUS_TLDS:
                if domain_lower.endswith(tld):
                    logger.warning(f"[HEURISTIC] Suspicious TLD detected: {domain}")
                    return {
                        'is_malicious': True,
                        'threat_type': 'SuspiciousTLD',
                        'source': 'Heuristic',
                        'confidence': 0.70,
                        'details': f'Domain uses suspicious TLD commonly abused by malware: {tld}'
                    }
            
            # Check for brand impersonation (phishing)
            for brand in ThreatIntel.PHISHING_BRANDS:
                if brand in domain_lower:
                    # Verify it's NOT the legitimate brand domain (e.g. paypal.com, *.paypal.com)
                    legitimate = False
                    for legit_tld in ['.com', '.org', '.net', '.io', '.co', '.dev', '.app', '.edu']:
                        legit_domain = f"{brand}{legit_tld}"
                        if domain_lower == legit_domain or domain_lower.endswith(f".{legit_domain}"):
                            legitimate = True
                            break
                    # Also allow trusted CDN/infrastructure domains that host brand assets
                    if not legitimate:
                        for suffix in ThreatIntel.TRUSTED_INFRA_SUFFIXES:
                            if domain_lower.endswith(suffix) or domain_lower.endswith(f'.{suffix}'):
                                legitimate = True
                                break
                    if not legitimate:
                        logger.warning(f"[HEURISTIC] Phishing suspect: '{brand}' in non-official domain {domain}")
                        return {
                            'is_malicious': True,
                            'threat_type': 'PhishingSuspect',
                            'source': 'Heuristic',
                            'confidence': 0.80,
                            'details': f'Possible phishing: "{brand}" in non-official domain'
                        }
            
            # Check for IP-based HTTP URLs (common in C2/malware delivery)
            # Only flag raw IP + HTTP (not all HTTP traffic, which causes false positives)
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain) and scheme == 'http':
                logger.warning(f"[HEURISTIC] HTTP to raw IP address: {domain}")
                return {
                    'is_malicious': True,
                    'threat_type': 'SuspiciousIPAccess',
                    'source': 'Heuristic',
                    'confidence': 0.75,
                    'details': f'HTTP connection to raw IP (common in C2/malware)'
                }
            
            # ---- EARLY RETURN: heuristic_only mode (no network calls) ----
            if heuristic_only:
                return {
                    'is_malicious': False,
                    'threat_type': 'clean',
                    'source': 'HeuristicCheck',
                    'confidence': 0.3,
                    'details': 'Passed heuristic checks (Layers 0-2)'
                }
            
            # ---- LAYER 1: URLhaus database (highest authority, requires network) ----
            try:
                response = requests.post(
                    ThreatIntel.URLHAUS_URL_API,
                    data={'url': full_url},
                    timeout=1
                )
                if response.status_code == 200:
                    data = response.json()
                    if data.get('query_status') == 'ok':
                        threat_type = data.get('threat', 'unknown')
                        logger.warning(f"[DETECTED] URLhaus: {full_url} is MALICIOUS - {threat_type}")
                        return {
                            'is_malicious': True,
                            'threat_type': threat_type,
                            'source': 'URLhaus',
                            'confidence': 0.95,
                            'details': f"Malicious URL in URLhaus database: {threat_type}"
                        }
            except Exception as e:
                logger.debug(f"URLhaus URL check failed for {full_url}: {e}")

            # URLhaus host/domain lookup
            try:
                response = requests.post(
                    ThreatIntel.URLHAUS_HOST_API,
                    data={'host': domain},
                    timeout=1
                )
                if response.status_code == 200:
                    data = response.json()
                    if data.get('query_status') == 'ok' and data.get('urls'):
                        threat_type = data['urls'][0].get('threat', 'unknown')
                        logger.warning(f"[DETECTED] URLhaus: host {domain} is MALICIOUS - {threat_type}")
                        return {
                            'is_malicious': True,
                            'threat_type': threat_type,
                            'source': 'URLhaus',
                            'confidence': 0.95,
                            'details': f"Malicious host in URLhaus database: {threat_type}"
                        }
            except Exception as e:
                logger.debug(f"URLhaus host check failed for {domain}: {e}")
            
            # ---- EARLY RETURN: quick_only mode (skip content analysis) ----
            if quick_only:
                return {
                    'is_malicious': False,
                    'threat_type': 'clean',
                    'source': 'QuickCheck',
                    'confidence': 0.3,
                    'details': 'Passed quick checks (Layers 0-2)'
                }
            
            try:
                resp = requests.get(full_url, timeout=5, verify=False, allow_redirects=True)
                resp_text = resp.text.lower()
                
                threat_indicators = {
                    'MalwareContent': [
                        'trojan', 'ransomware', 'exploit kit', 'drive-by download',
                        'malvertisement', 'adware', 'spyware', 'your computer is infected',
                        'download now to fix', 'call microsoft support', 'tech support'
                    ],
                    'PhishingContent': [
                        'verify your account', 'confirm your identity',
                        'update your payment', 'your account has been suspended',
                        'unauthorized access detected', 'click here to verify',
                        'enter your password below', 'confirm your social security',
                        'enter your credit card'
                    ],
                    'ScamContent': [
                        'congratulations you won', 'claim your prize',
                        'you have been selected', 'lottery winner',
                        'wire transfer required'
                    ]
                }
                
                for threat_type, indicators in threat_indicators.items():
                    for indicator in indicators:
                        if indicator in resp_text:
                            logger.warning(f"[CONTENT] {threat_type} in {domain}: {indicator}")
                            return {
                                'is_malicious': True,
                                'threat_type': threat_type,
                                'source': 'ContentAnalysis',
                                'confidence': 0.80,
                                'details': f'Page contains suspicious content: {indicator}'
                            }
                
                # ---- LAYER 3b: HTTP login form detection (credential theft risk) ----
                if scheme == 'http':
                    # Detect login/password forms served over unencrypted HTTP
                    login_indicators = [
                        'type="password"', "type='password'", 'type=password',
                        'name="password"', "name='password'", 'name="pass"',
                        'name="passwd"', 'name="pwd"',
                        'input type="hidden" name="login"',
                    ]
                    login_form_count = sum(1 for pat in login_indicators if pat in resp_text)
                    has_form = '<form' in resp_text
                    
                    if has_form and login_form_count >= 1:
                        logger.warning(f"[CONTENT] Insecure login form over HTTP: {domain}")
                        return {
                            'is_malicious': True,
                            'threat_type': 'InsecureLoginForm',
                            'source': 'ContentAnalysis',
                            'confidence': 0.85,
                            'details': f'Login/password form served over unencrypted HTTP on {domain}'
                        }
                
                # ---- LAYER 3c: SQL injection vulnerability indicators ----
                sqli_indicators = [
                    'sql syntax', 'mysql_', 'you have an error in your sql',
                    'unclosed quotation mark', 'odbc driver', 'jdbc',
                    'sql server', 'ora-', 'pg_query', 'sqlite3',
                    'warning: mysql', 'warning: pg_',
                ]
                sqli_count = sum(1 for pat in sqli_indicators if pat in resp_text)
                if sqli_count >= 1:
                    logger.warning(f"[VULN] SQL error disclosure on {domain}")
                    return {
                        'is_malicious': True,
                        'threat_type': 'SQLInjectionVulnerable',
                        'source': 'VulnAnalysis',
                        'confidence': 0.90,
                        'details': f'Site exposes SQL error messages (vulnerable to injection): {domain}'
                    }
            except Exception as e:
                logger.debug(f"Content analysis failed for {url}: {e}")
            
            # All checks passed - site appears clean
            return {
                'is_malicious': False,
                'threat_type': 'clean',
                'source': 'MultiLayerCheck',
                'confidence': 0.5,
                'details': 'Passed all threat checks'
            }
            
        except Exception as e:
            logger.warning(f"URL reputation check failed for {url}: {e}")
        
        return {
            'is_malicious': False,
            'threat_type': 'unknown',
            'source': 'Error',
            'confidence': 0.0,
            'details': 'Check failed'
        }
    
    @staticmethod
    def check_ip_reputation(ip: str) -> Dict[str, Any]:
        """Check IP against abuse databases
        
        Uses AbuseIPDB if API key available, otherwise returns placeholder.
        """
        try:
            # Try AbuseIPDB if key is configured
            if ThreatIntel.ABUSEIPDB_KEY:
                response = requests.get(
                    ThreatIntel.ABUSEIPDB_API,
                    headers={
                        'Key': ThreatIntel.ABUSEIPDB_KEY,
                        'Accept': 'application/json'
                    },
                    params={
                        'ipAddress': ip,
                        'maxAgeInDays': 90,
                        'verbose': ''
                    },
                    timeout=1
                )
                
                if response.status_code == 200:
                    data = response.json()
                    abuse_score = data.get('data', {}).get('abuseConfidenceScore', 0)
                    
                    if abuse_score > 50:
                        logger.info(f"✓ AbuseIPDB: {ip} flagged (score: {abuse_score})")
                        return {
                            'is_malicious': True,
                            'threat_type': 'malicious_ip',
                            'source': 'AbuseIPDB',
                            'confidence': abuse_score / 100.0,
                            'details': f'Abuse score: {abuse_score}/100'
                        }
        except Exception as e:
            logger.warning(f"AbuseIPDB check failed for {ip}: {e}")
        
        # Fallback: Shodan InternetDB (free, no API key needed)
        try:
            resp = requests.get(f"{ThreatIntel.SHODAN_INTERNETDB_API}{ip}", timeout=1)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get('vulns', [])
                tags = data.get('tags', [])
                
                # Flag if IP has known malware/C2 tags or many vulnerabilities
                malicious_tags = {'malware', 'phishing', 'c2', 'compromised', 'botnet'}
                found_tags = malicious_tags.intersection(set(t.lower() for t in tags))
                
                if found_tags or len(vulns) > 5:
                    confidence = 0.75 if found_tags else 0.55
                    detail = f"Tags: {', '.join(found_tags)}" if found_tags else f"{len(vulns)} known vulnerabilities"
                    logger.warning(f"[SHODAN] IP {ip} flagged: {detail}")
                    return {
                        'is_malicious': True,
                        'threat_type': 'MaliciousIP',
                        'source': 'Shodan_InternetDB',
                        'confidence': confidence,
                        'details': detail
                    }
        except Exception as e:
            logger.debug(f"Shodan InternetDB check failed for {ip}: {e}")
        
        return {
            'is_malicious': False,
            'threat_type': 'clean',
            'source': 'ThreatIntel',
            'confidence': 0.0,
            'details': 'No threat indicators found'
        }
    
    @staticmethod
    def check_domain_age(domain: str) -> Dict[str, Any]:
        """Check if domain is suspiciously new (often used by malware)"""
        try:
            # This is a simple check - a real implementation would use WHOIS data
            # For now, we'll return a placeholder
            return {
                'is_new': False,
                'age_days': None,
                'confidence': 0.0
            }
        except Exception as e:
            logger.warning(f"Domain age check failed: {e}")
            return {
                'is_new': False,
                'age_days': None,
                'confidence': 0.0
            }
    
    @staticmethod
    def check_ssl_certificate(url: str) -> Dict[str, Any]:
        """Check SSL certificate validity and trust"""
        try:
            # Attempt connection and check certificate
            response = requests.head(url, timeout=5, verify=True)
            return {
                'is_valid': True,
                'trusted': True,
                'details': 'Valid SSL certificate'
            }
        except requests.exceptions.SSLError as e:
            logger.warning(f"SSL error for {url}: {e}")
            return {
                'is_valid': False,
                'trusted': False,
                'details': f'SSL error: {str(e)[:50]}'
            }
        except Exception as e:
            logger.warning(f"Certificate check failed: {e}")
            return {
                'is_valid': None,
                'trusted': None,
                'details': 'Check unavailable'
            }
    
    @staticmethod
    def comprehensive_check(target: str, port: int = 443) -> Dict[str, Any]:
        """Run comprehensive threat intelligence check on target"""
        url = f"https://{target}:{port}" if ':' not in target else f"https://{target}"
        
        logger.info(f"Running threat intel check on {target}...")
        
        results = {
            'target': target,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'checks': {},
            'overall_risk': 'unknown'
        }
        
        # URL reputation check — pass full URL with scheme so heuristics work correctly
        url_check = ThreatIntel.check_url_reputation(url)
        results['checks']['url_reputation'] = url_check
        
        # IP reputation check  
        ip_check = ThreatIntel.check_ip_reputation(target)
        results['checks']['ip_reputation'] = ip_check
        
        # SSL certificate check
        ssl_check = ThreatIntel.check_ssl_certificate(url)
        results['checks']['ssl_certificate'] = ssl_check
        
        # Determine overall risk
        if url_check['is_malicious'] or ip_check['is_malicious']:
            results['overall_risk'] = 'HIGH'
        elif ssl_check['is_valid'] == False:
            results['overall_risk'] = 'MEDIUM'
        else:
            results['overall_risk'] = 'LOW'
        
        logger.info(f"Threat intel complete: {target} = {results['overall_risk']} risk")
        return results


# Global threat intel instance
threat_intel = ThreatIntel()
