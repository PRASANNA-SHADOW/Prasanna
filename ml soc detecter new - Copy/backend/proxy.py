"""
backend/proxy.py  —  Local HTTP Proxy Server
============================================
Intercepts every HTTP request that the browser sends through this proxy,
runs the URL through the ML threat-intelligence model and either:
  • BLOCKS  (malicious) → returns a custom HTML block page
  • FORWARDS (normal)   → fetches the real site and streams the response back

Browser proxy configuration:
  HTTP Proxy   : localhost   Port: 8080
  HTTPS: CONNECT tunnels are forwarded blindly (no ML inspection —
  inspecting TLS requires a MITM CA cert, which is out of scope).

Endpoints (direct requests to this proxy, not proxied):
  GET /stats         → {"malicious": int, "benign": int, "total": int,
                         "last_status": "malicious"|"normal"|null}
  GET /proxy/health  → {"status": "ok"}
"""

from __future__ import annotations

import json
import select
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlparse

import requests as _requests

# ── Attempt to import project threat-intel; fall back to direct /predict call ─
try:
    import os, sys as _sys
    _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _root not in _sys.path:
        _sys.path.insert(0, _root)
    from backend.threat_intel import ThreatIntel as _TI
    _threat_intel = _TI()
    print("[PROXY] Loaded local ThreatIntel model.", flush=True)
    USE_LOCAL_MODEL = True
except Exception as _e:
    print(f"[PROXY] ThreatIntel import failed ({_e}). Will call /predict API.", flush=True)
    USE_LOCAL_MODEL = False

# ── Proxy configuration ───────────────────────────────────────────────────────
PROXY_HOST    = "0.0.0.0"
PROXY_PORT    = 8080
BACKEND_API   = "http://localhost:8001"  # Fallback API endpoint
CONNECT_TIMEOUT = 10   # seconds for upstream fetch
TUNNEL_CHUNK  = 4096   # bytes per select/recv iteration

# ── In-memory event-based counters ───────────────────────────────────────────
_lock           = threading.Lock()
_malicious_count = 0
_benign_count    = 0
_last_status: Optional[str] = None   # "malicious" | "normal"
_events: list[dict] = []             # full event log


def _record(status: str, url: str) -> None:
    """Thread-safe counter update."""
    global _malicious_count, _benign_count, _last_status
    event = {
        "status":    status,
        "url":       url,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    with _lock:
        if status == "malicious":
            _malicious_count += 1
        else:
            _benign_count += 1
        _last_status = status
        _events.append(event)
    print(
        f"[PROXY-COUNTER] status={status:10s} | "
        f"malicious={_malicious_count}  benign={_benign_count}  "
        f"total={_malicious_count + _benign_count}",
        flush=True,
    )


def _get_stats() -> dict:
    with _lock:
        return {
            "malicious":   _malicious_count,
            "benign":      _benign_count,
            "total":       _malicious_count + _benign_count,
            "last_status": _last_status,
        }


# ── ML prediction ─────────────────────────────────────────────────────────────
def _predict_url(url: str) -> str:
    """Return 'malicious' or 'normal'. Never raises."""
    print(f"[PROXY-PREDICT] Checking URL: {url}", flush=True)
    try:
        if USE_LOCAL_MODEL:
            result     = _threat_intel.check_url_reputation(url, heuristic_only=False)
            is_mal     = result.get("is_malicious", False)
            status_str = "malicious" if is_mal else "normal"
            print(
                f"[PROXY-PREDICT] verdict={status_str}  "
                f"threat={result.get('threat_type','N/A')}  "
                f"confidence={result.get('confidence', 0):.2f}",
                flush=True,
            )
            return status_str
        else:
            # Call the FastAPI /predict endpoint
            resp = _requests.post(
                f"{BACKEND_API}/predict",
                json={"url": url},
                timeout=8,
            )
            if resp.ok:
                status_str = str(resp.json().get("status", "normal")).lower()
                print(f"[PROXY-PREDICT] API verdict={status_str}", flush=True)
                return status_str
            print(f"[PROXY-PREDICT] API error {resp.status_code}, defaulting normal", flush=True)
            return "normal"
    except Exception as exc:
        print(f"[PROXY-PREDICT] Error: {exc} — defaulting to normal", flush=True)
        return "normal"


# ── Block-page HTML ───────────────────────────────────────────────────────────
def _block_page(url: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Access Blocked</title>
  <style>
    *{{margin:0;padding:0;box-sizing:border-box}}
    body{{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e5e7eb;
         display:flex;align-items:center;justify-content:center;min-height:100vh}}
    .card{{background:#1e0a0a;border:2px solid #ef4444;border-radius:16px;
           padding:50px 60px;max-width:680px;text-align:center;
           box-shadow:0 0 40px rgba(239,68,68,.35)}}
    .icon{{font-size:4rem;margin-bottom:20px}}
    h1{{color:#fca5a5;font-size:2rem;margin-bottom:14px}}
    .url{{background:#3b0f0f;color:#f87171;font-family:monospace;font-size:.85rem;
          padding:10px 14px;border-radius:8px;word-break:break-all;
          margin:18px 0;display:inline-block;max-width:100%}}
    p{{color:#9ca3af;line-height:1.7;margin-top:12px}}
    .badge{{display:inline-block;background:#ef4444;color:#fff;
            font-size:.75rem;font-weight:700;padding:3px 12px;
            border-radius:20px;margin-top:18px;letter-spacing:.5px}}
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">&#128683;</div>
    <h1>Access Blocked &mdash; Malicious Website</h1>
    <div class="url">{url}</div>
    <p>The ML-based SOC proxy identified this URL as a threat.<br>
       Your request has been blocked to protect you from malware,<br>
       phishing, or other malicious activity.</p>
    <div class="badge">ML SOC PROXY &nbsp;&#8212;&nbsp; THREAT BLOCKED</div>
  </div>
</body>
</html>""".encode("utf-8")


# ── Request handler ───────────────────────────────────────────────────────────
class ProxyHandler(BaseHTTPRequestHandler):
    """Handle every incoming browser request."""

    # Silence default access log (we print our own)
    def log_message(self, format, *args):
        pass

    # ── Helper: send a full HTTP error ───────────────────────────────────────
    def _send_error_response(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    # ── /stats and /proxy/health — direct requests to the proxy itself ────────
    def _handle_local_path(self) -> bool:
        """
        Returns True and responds if the path is a local proxy endpoint.
        Returns False if the request is a normal proxy request.
        """
        path = self.path.rstrip("/")
        if path in ("/stats", "/proxy/stats"):
            stats  = _get_stats()
            body   = json.dumps(stats).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return True
        if path == "/proxy/health":
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return True
        return False

    # ── HTTP GET / POST / etc. ────────────────────────────────────────────────
    def _do_http_method(self) -> None:
        # Local endpoint?
        if not self.path.startswith("http"):
            if not self._handle_local_path():
                self._send_error_response(
                    400, b"<h1>Bad Request</h1><p>This is an HTTP proxy.</p>",
                    "text/html"
                )
            return

        target_url = self.path
        print(f"[PROXY] Intercepted {self.command} {target_url}", flush=True)

        # ── ML prediction ─────────────────────────────────────────────────
        verdict = _predict_url(target_url)
        _record(verdict, target_url)

        if verdict == "malicious":
            print(f"[PROXY] BLOCKED  malicious URL: {target_url}", flush=True)
            block = _block_page(target_url)
            self._send_error_response(403, block, "text/html; charset=utf-8")
            return

        # ── Forward to real server ────────────────────────────────────────
        print(f"[PROXY] FORWARDING normal URL: {target_url}", flush=True)
        try:
            # Collect request body (for POST etc.)
            body = None
            content_len = int(self.headers.get("Content-Length", 0) or 0)
            if content_len > 0:
                body = self.rfile.read(content_len)

            # Strip hop-by-hop headers
            hop_by_hop = {
                "connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers",
                "transfer-encoding", "upgrade", "proxy-connection",
            }
            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in hop_by_hop and k.lower() != "host"
            }

            resp = _requests.request(
                method=self.command,
                url=target_url,
                headers=fwd_headers,
                data=body,
                allow_redirects=True,
                timeout=CONNECT_TIMEOUT,
                stream=True,
                verify=False,           # upstream cert check relaxed in proxy mode
            )

            print(
                f"[PROXY] Upstream {resp.status_code} for {target_url}",
                flush=True,
            )

            self.send_response(resp.status_code)
            for hdr, val in resp.headers.items():
                if hdr.lower() in hop_by_hop:
                    continue
                self.send_header(hdr, val)
            self.end_headers()

            for chunk in resp.iter_content(chunk_size=8192):
                self.wfile.write(chunk)

        except Exception as exc:
            print(f"[PROXY] Forward error for {target_url}: {exc}", flush=True)
            err = f"<h1>Proxy Error</h1><p>{exc}</p>".encode()
            self._send_error_response(502, err, "text/html")

    # Bind all common HTTP verbs to the same handler
    do_GET     = _do_http_method
    do_POST    = _do_http_method
    do_PUT     = _do_http_method
    do_DELETE  = _do_http_method
    do_PATCH   = _do_http_method
    do_HEAD    = _do_http_method
    do_OPTIONS = _do_http_method

    # ── CONNECT (HTTPS tunnelling) ────────────────────────────────────────────
    def do_CONNECT(self) -> None:
        """
        Forward HTTPS CONNECT tunnels blindly (no ML inspection — TLS prevents it).
        ML inspection of HTTPS would require a MITM CA certificate.
        """
        host, _, port_str = self.path.partition(":")
        port = int(port_str) if port_str else 443

        print(f"[PROXY] CONNECT tunnel → {host}:{port}  (HTTPS, forwarded blindly)", flush=True)

        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except Exception as exc:
            print(f"[PROXY] CONNECT failed for {host}:{port}: {exc}", flush=True)
            self.send_response(502)
            self.send_header("Connection", "close")
            self.end_headers()
            return

        self.send_response(200, "Connection Established")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        # Relay bytes in both directions until one side closes
        client = self.connection
        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], sockets, 60)
                if not readable:
                    break
                for sock in readable:
                    try:
                        data = sock.recv(TUNNEL_CHUNK)
                    except Exception:
                        data = b""
                    if not data:
                        return
                    dest = upstream if sock is client else client
                    try:
                        dest.sendall(data)
                    except Exception:
                        return
        finally:
            upstream.close()


# ── Server startup ────────────────────────────────────────────────────────────
def start_proxy(host: str = PROXY_HOST, port: int = PROXY_PORT) -> None:
    """Start the proxy server (blocking). Call from a daemon thread."""
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    server = ThreadingHTTPServer((host, port), ProxyHandler)
    server.daemon_threads = True
    print(f"[PROXY] HTTP Proxy listening on {host}:{port}", flush=True)
    print(f"[PROXY] Configure your browser: HTTP Proxy = localhost  Port = {port}", flush=True)
    print(f"[PROXY] Stats endpoint: http://localhost:{port}/stats", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[PROXY] Shutting down.", flush=True)
        server.shutdown()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PROXY_PORT
    start_proxy(port=port)
