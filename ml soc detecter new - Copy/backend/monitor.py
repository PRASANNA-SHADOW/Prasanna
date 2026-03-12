"""Background target monitor manager

Performs real HTTP requests to targets, checks real threat intelligence APIs,
applies heuristic checks and calls ML detection engine.
Stores recent alerts for frontend polling.
"""
import threading
import time
import requests
from datetime import datetime
from typing import Dict, Any, List
from collections import deque
from backend.engine import DetectionEngine
from backend.threat_intel import threat_intel
from backend.utils.logger import setup_logger
from config.settings import settings

logger = setup_logger(__name__)


class MonitorWorker(threading.Thread):
    # Real malware signatures and threat patterns
    MALWARE_SIGNATURES = {
        'trojan': ['trojan', 'backdoor', 'rat', 'remote access', 'c2'],
        'ransomware': ['ransomware', 'encrypt', 'payment', 'bitcoin'],
        'botnet': ['botnet', 'bot client', 'zombie', 'dga'],
        'worm': ['worm', 'propagat', 'replicate'],
        'spyware': ['spyware', 'keylog', 'stealer'],
        'rootkit': ['rootkit', 'kernel mode'],
        'cryptominer': ['cryptominer', 'coin miner', 'xmrig'],
    }
    
    def __init__(self, target: str, port: int, interval: float, engine: DetectionEngine, alerts: deque, stop_event: threading.Event):
        super().__init__(daemon=True)
        self.target = target
        self.port = port
        self.interval = interval
        self.engine = engine
        self.alerts = alerts
        # status dict will be injected by manager to track metrics
        self.status = {'requests': 0, 'threats': 0, 'last_check': None}
        self.stop_event = stop_event

    def build_features(self, response_time: float, content_len: int, status_code: int, 
                       headers: dict = None, body_text: str = "") -> List[float]:
        """Extract realistic threat indicators from HTTP response"""
        features = [0.0] * 45
        idx = 0
        
        # === TIMING FEATURES (0-4) ===
        features[idx] = min(response_time, 10.0) / 10.0  # Slow response = suspicious
        idx += 1
        features[idx] = 1.0 if response_time > 5.0 else 0.0  # Slowloris attack indicator
        idx += 1
        features[idx] = 1.0 if response_time > 0.5 and response_time < 2.0 else 0.0  # Timing anomaly
        idx += 1
        
        # === HTTP STATUS FEATURES (3-8) ===
        features[idx] = 1.0 if 500 <= status_code < 600 else 0.0  # Server error = suspicious
        idx += 1
        features[idx] = 1.0 if status_code == 403 else 0.0  # Forbidden (WAF block?)
        idx += 1
        features[idx] = 1.0 if status_code == 429 else 0.0  # Rate limited
        idx += 1
        features[idx] = 1.0 if status_code >= 400 else 0.0  # Any 4xx/5xx error
        idx += 1
        
        # === CONTENT SIZE FEATURES (8-12) ===
        features[idx] = min(content_len, 1_000_000) / 1_000_000
        idx += 1
        features[idx] = 1.0 if content_len == 0 else 0.0  # Empty response = suspicious
        idx += 1
        features[idx] = 1.0 if content_len > 10_000_000 else 0.0  # Huge response = possible data exfil
        idx += 1
        features[idx] = 1.0 if content_len < 100 and 200 <= status_code < 300 else 0.0  # Suspiciously small
        idx += 1
        
        # === HEADER ANALYSIS (12-22) ===
        if headers:
            # Missing security headers (XSS, clickjacking, etc.)
            features[idx] = 0.0 if headers.get('x-frame-options') else 1.0
            idx += 1
            features[idx] = 0.0 if headers.get('x-content-type-options') else 1.0
            idx += 1
            features[idx] = 0.0 if headers.get('content-security-policy') else 1.0
            idx += 1
            features[idx] = 0.0 if headers.get('strict-transport-security') else 1.0
            idx += 1
            
            # Suspicious headers
            server = headers.get('server', '').lower()
            features[idx] = 1.0 if 'nginx' in server and 'old' in server else 0.0  # Old server
            idx += 1
            features[idx] = 1.0 if 'badserver' in server or 'unknown' in server else 0.0
            idx += 1
            
            # Redirect loops
            location = headers.get('location', '')
            features[idx] = 1.0 if location and 'redirect' in location.lower() else 0.0
            idx += 1
        else:
            idx += 7
        
        # === CONTENT ANALYSIS (22-35) ===
        body_lower = body_text.lower()
        
        # SQL Injection indicators
        sql_keywords = ['union', 'select', 'drop', 'insert', 'delete', 'exec', '--', '/*', '*/']
        sql_count = sum(1 for kw in sql_keywords if kw in body_lower)
        features[idx] = min(sql_count / 5.0, 1.0)
        idx += 1
        
        # XSS indicators
        xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=', 'alert(']
        xss_count = sum(1 for pat in xss_patterns if pat in body_lower)
        features[idx] = min(xss_count / 3.0, 1.0)
        idx += 1
        
        # Command injection
        cmd_patterns = ['bash', 'sh -i', 'cmd.exe', 'powershell', '`whoami`', '$(whoami)']
        cmd_count = sum(1 for pat in cmd_patterns if pat in body_lower)
        features[idx] = min(cmd_count / 3.0, 1.0)
        idx += 1
        
        # Phishing/malware keywords
        malware_keywords = ['trojan', 'ransomware', 'botnet', 'malware', 'exploit', 'payload', 'shellcode']
        mal_count = sum(1 for kw in malware_keywords if kw in body_lower)
        features[idx] = min(mal_count / 4.0, 1.0)
        idx += 1
        
        # Error messages (info disclosure)
        error_patterns = ['traceback', 'sql error', 'database error', 'exception', 'stack trace']
        err_count = sum(1 for pat in error_patterns if pat in body_lower)
        features[idx] = min(err_count / 3.0, 1.0)
        idx += 1
        
        # Suspicious file downloads
        file_patterns = ['.exe', '.dll', '.scr', '.vbs', '.ps1', '.bat']
        file_count = sum(1 for pat in file_patterns if pat in body_lower)
        features[idx] = min(file_count / 3.0, 1.0)
        idx += 1
        
        # Obfuscated/encoded content (base64, hex)
        suspicious_encoding = body_text.count('%') + body_text.count('\\x') + body_text.count('\\u')
        features[idx] = min(suspicious_encoding / 100.0, 1.0)
        idx += 1
        
        # === NETWORK BEHAVIOR (35-44) ===
        # Redirect chains
        features[idx] = 1.0 if status_code in [301, 302, 307] else 0.0
        idx += 1
        
        # Connection issues
        features[idx] = 0.0  # Placeholder for timeout detection
        idx += 1
        
        # SSL/TLS certificate issues (would need separate verification)
        features[idx] = 0.0  # Placeholder
        idx += 1
        
        # Fill remaining with 0
        while idx < 45:
            features[idx] = 0.0
            idx += 1
            
        return features

    def run(self):
        url = self.target
        if self.port:
            # allow target to be hostname or ip; use scheme if provided
            if not url.startswith('http'):
                url = f'https://{url}:{self.port}' if str(self.port) in ('443', '8443') else f'http://{url}:{self.port}'

        logger.info(f"Monitor started for {self.target}:{self.port} (interval={self.interval}s)")
        
        # First check: Run real threat intelligence check (URLhaus, AbuseIPDB)
        intel_result = None
        try:
            logger.info(f"Running threat intelligence check for {self.target}...")
            intel_result = threat_intel.comprehensive_check(self.target, self.port)
            intel_risk = intel_result.get('overall_risk', 'unknown')
            logger.info(f"Threat intel result: {self.target} = {intel_risk} RISK")
        except Exception as e:
            logger.warning(f"Threat intel check failed: {e}")
            intel_result = {
                'overall_risk': 'unknown',
                'checks': {
                    'url_reputation': {'is_malicious': False, 'threat_type': 'unknown'}
                }
            }
            intel_risk = 'unknown'

        while not self.stop_event.is_set():
            try:
                t0 = time.time()
                try:
                    resp = requests.get(url, timeout=10, verify=False)
                    rt = time.time() - t0
                except requests.exceptions.RequestException as e:
                    rt = time.time() - t0
                    logger.warning(f"Request failed for {url}: {e}")
                    # Connection failures are treated as unreachable (not malicious)
                    try:
                        self.status['requests'] += 1
                        self.status['last_check'] = time.strftime('%Y-%m-%d %H:%M:%S')
                        self.status['last_error'] = str(e)
                    except Exception:
                        pass
                    time.sleep(self.interval)
                    continue
                
                content_len = len(resp.content)
                status = resp.status_code
                
                # Get response body and headers for analysis
                try:
                    body_text = resp.text[:50000]  # Limit to first 50KB
                except:
                    body_text = ""
                try:
                    self.status['last_error'] = None
                except Exception:
                    pass

                # Build features with threat indicators
                features = self.build_features(rt, content_len, status, headers=dict(resp.headers), body_text=body_text)
                ml_result = None
                if self.engine and self.engine.is_ready:
                    ml_result = self.engine.predict(features)

                # Heuristic checks - now more sophisticated
                heuristic_alert = False
                reasons = []
                
                # PRIMARY: Check threat intelligence (REAL THREAT DATABASE)
                if intel_risk == 'HIGH':
                    heuristic_alert = True
                    reasons.append(f'THREAT_INTEL_HIGH_{intel_result["checks"]["url_reputation"]["threat_type"]}')
                elif intel_risk == 'MEDIUM':
                    # Could upgrade to alert or just flag
                    if intel_result['checks'].get('ssl_certificate', {}).get('is_valid') == False:
                        heuristic_alert = True
                        reasons.append('Invalid_SSL_Certificate')
                
                # SECONDARY: Status code issues
                if status >= 500:
                    heuristic_alert = True
                    reasons.append(f'Server_Error_{status}')
                if status == 403:
                    heuristic_alert = True
                    reasons.append('WAF_Blocked')
                if status == 429:
                    heuristic_alert = True
                    reasons.append('Rate_Limited')
                    
                # TERTIARY: Timing attacks
                if rt > 5.0:
                    heuristic_alert = True
                    reasons.append(f'Slowloris_Attack_{rt:.2f}s')
                elif rt > 2.0:
                    heuristic_alert = True
                    reasons.append(f'Slow_Response_{rt:.2f}s')
                
                # QUATERNARY: Content analysis (pattern matching fallback)
                text = resp.text.lower() if resp.text else ""
                
                # Only flag content patterns as secondary evidence
                found_patterns = []
                if any(kw in text for kw in ['<script', 'javascript:', 'onerror=', 'onload=']):
                    found_patterns.append('XSS_Pattern')
                if any(kw in text for kw in ['union select', 'or 1=1', 'drop table']):
                    found_patterns.append('SQL_Pattern')
                if any(kw in text for kw in ['cmd.exe', 'powershell']):
                    found_patterns.append('Command_Pattern')
                
                # Only alert on content patterns if intel check was inconclusive
                if found_patterns and intel_risk != 'LOW':
                    heuristic_alert = True
                    reasons.extend(found_patterns)
                    
                if any(kw in text for kw in ['.exe', '.dll', '.scr', '.bat']):
                    heuristic_alert = True
                    reasons.append('Suspicious_Download')
                    
                # Missing security headers
                missing_headers = []
                if not resp.headers.get('x-frame-options'):
                    missing_headers.append('X-Frame-Options')
                if not resp.headers.get('content-security-policy'):
                    missing_headers.append('CSP')
                if missing_headers:
                    reasons.append(f'Missing_Headers_{",".join(missing_headers)}')

                alert_triggered = False
                alert_info: Dict[str, Any] = {
                    'target': f"{self.target}:{self.port}",
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'response_time': rt,
                    'status_code': status,
                    'content_len': content_len,
                    'threat_intel': {
                        'risk_level': intel_risk,
                        'url_malicious': intel_result['checks']['url_reputation']['is_malicious'],
                        'threat_type': intel_result['checks']['url_reputation']['threat_type'],
                        'source': 'URLhaus'
                    },
                    'heuristic': heuristic_alert,
                    'heuristic_reasons': reasons,
                    'ml_result': ml_result
                }

                # Decide final alert: PRIMARY = Threat Intel, SECONDARY = Heuristic, TERTIARY = ML
                threat_intel_flag = intel_result['checks']['url_reputation']['is_malicious']
                
                ml_flag = False
                if ml_result and isinstance(ml_result, dict):
                    try:
                        pred = int(ml_result.get('prediction', 0))
                        conf = float(ml_result.get('confidence', 0.0))
                        if pred == 1 and conf >= settings.MALWARE_THRESHOLD:
                            ml_flag = True
                    except Exception:
                        ml_flag = False

                if threat_intel_flag or heuristic_alert or ml_flag:
                    alert_info['alert'] = True
                    alert_info['ml_flag'] = ml_flag
                    alert_info['intel_flag'] = threat_intel_flag
                    alert_info['confidence'] = ml_result.get('confidence') if ml_result else None
                    self.alerts.appendleft(alert_info)
                    # update status
                    try:
                        self.status['threats'] += 1
                    except Exception:
                        pass
                    logger.warning(f"ALERT: {alert_info}")
                else:
                    alert_info['alert'] = False
                    # keep last few non-alerts optionally
                    logger.debug(f"Monitor check OK: {self.target} rt={rt:.2f}s status={status}")
                # update request count and last check time
                try:
                    self.status['requests'] += 1
                    self.status['last_check'] = time.strftime('%Y-%m-%d %H:%M:%S')
                except Exception:
                    pass
            except Exception as e:
                logger.error(f"Monitoring error for {self.target}:{self.port} - {e}")
                self.alerts.appendleft({
                    'target': f"{self.target}:{self.port}",
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'error': str(e),
                    'alert': True
                })

            # Sleep until next interval or exit
            for _ in range(int(max(1, self.interval))):
                if self.stop_event.is_set():
                    break
                time.sleep(1)


class MonitorManager:
    def __init__(self, engine: DetectionEngine = None):
        self.engine = engine
        self.monitors: Dict[str, Dict] = {}
        self.alerts: deque = deque(maxlen=10)  # Reduced: stop sooner after user closes site

    def start_monitor(self, target: str, port: int = 443, interval: float = 2.0) -> bool:
        key = f"{target}:{port}"
        if key in self.monitors:
            return False

        stop_event = threading.Event()
        # prepare status dict and pass to worker
        status = {'requests': 0, 'threats': 0, 'last_check': None}
        worker = MonitorWorker(target=target, port=port, interval=interval, engine=self.engine, alerts=self.alerts, stop_event=stop_event)
        # attach the manager-provided status dict to worker
        worker.status = status
        self.monitors[key] = {
            'thread': worker,
            'stop_event': stop_event,
            'started_at': time.time(),
            'interval': interval,
            'status': status
        }
        worker.start()
        return True

    def stop_monitor(self, target: str, port: int = 443) -> bool:
        key = f"{target}:{port}"
        info = self.monitors.get(key)
        if not info:
            return False
        info['stop_event'].set()
        # thread is daemon; we still remove entry
        del self.monitors[key]
        return True

    def status(self) -> Dict[str, Any]:
        now = datetime.now()
        # prepare per-monitor metrics
        monitors_info = []
        for k, v in self.monitors.items():
            s = v.get('status', {})
            interval = float(v.get('interval', 2.0))
            recent_window = max(interval * 2.0, 5.0)
            last_alert_at = None
            last_alert = None
            for alert in self.alerts:
                if alert.get('target') == k and alert.get('alert') is True:
                    last_alert = alert
                    last_alert_at = alert.get('timestamp')
                    break
            current_state = 'benign'
            if last_alert_at:
                try:
                    ts = datetime.strptime(last_alert_at, '%Y-%m-%d %H:%M:%S')
                    if (now - ts).total_seconds() <= recent_window:
                        current_state = 'malicious'
                except Exception:
                    current_state = 'unknown'

            monitors_info.append({
                'target': k,
                'started_at': v.get('started_at'),
                'requests': s.get('requests', 0),
                'threats': s.get('threats', 0),
                'last_check': s.get('last_check'),
                'last_error': s.get('last_error'),
                'current_state': current_state,
                'last_alert': last_alert
            })

        return {
            'active': [m['target'] for m in monitors_info],
            'count': len(self.monitors),
            'monitors': monitors_info,
            'alerts': list(self.alerts)[:20]
        }


monitor_manager = MonitorManager()
