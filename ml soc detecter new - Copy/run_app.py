"""Run backend + frontend simultaneously in a single terminal with live logs."""
import os
import sys
import io
import subprocess
import webbrowser
import time
import socket
import threading
from pathlib import Path
from http.server import HTTPServer, SimpleHTTPRequestHandler

# Force UTF-8 output so unicode symbols don't crash on Windows cp1252 terminals
if hasattr(sys.stdout, 'buffer'):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)
if hasattr(sys.stderr, 'buffer'):
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace', line_buffering=True)

# ── Fixed ports (change here if needed) ───────────────────────────────────────
API_PORT      = 8001
FRONTEND_PORT = 8002
PROXY_PORT    = 8080

# ── Helpers ───────────────────────────────────────────────────────────────────

def is_port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("", port))
            return False
        except OSError:
            return True


def find_available_port(start: int, max_attempts: int = 20) -> int:
    for p in range(start, start + max_attempts):
        if not is_port_in_use(p):
            return p
    raise RuntimeError(f"No free port found starting at {start}")


def stream_output(proc: subprocess.Popen, prefix: str) -> None:
    """Read stdout + stderr from a subprocess and print with a prefix tag."""
    def _pipe(stream, tag):
        try:
            for raw in stream:
                line = raw.decode(errors="replace").rstrip()
                if line:
                    print(f"  [{tag}] {line}", flush=True)
        except Exception:
            pass

    threading.Thread(target=_pipe, args=(proc.stdout, prefix), daemon=True).start()
    threading.Thread(target=_pipe, args=(proc.stderr, prefix), daemon=True).start()


def wait_for_port(port: int, timeout: float = 30.0) -> bool:
    """Block until the given port accepts connections or timeout expires."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.4)
    return False


def start_frontend_server(frontend_port: int, api_port: int) -> HTTPServer:
    """Serve the frontend/ folder, injecting the API port and proxy port into index.html."""
    project_root = Path(__file__).parent
    frontend_dir  = str((project_root / "frontend").resolve())

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path in ("/", "/index.html"):
                index_file = os.path.join(frontend_dir, "index.html")
                try:
                    with open(index_file, encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    inject  = (
                        f'<script>window.API_PORT = {api_port};'
                        f' window.PROXY_PORT = {PROXY_PORT};</script>'
                    )
                    content = content.replace("</head>", f"{inject}</head>", 1)
                    encoded = content.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)
                    return
                except Exception as exc:
                    print(f"  [FRONTEND] Error serving index.html: {exc}")
            # Serve other static files (app.js, style.css, etc.) directly from frontend_dir
            request_path = self.path.split("?")[0].lstrip("/") or "index.html"
            file_path = os.path.join(frontend_dir, request_path)
            if os.path.isfile(file_path):
                mime_map = {
                    ".js": "application/javascript",
                    ".css": "text/css",
                    ".html": "text/html",
                    ".json": "application/json",
                    ".png": "image/png",
                    ".ico": "image/x-icon",
                }
                ext = os.path.splitext(file_path)[1].lower()
                mime = mime_map.get(ext, "application/octet-stream")
                try:
                    with open(file_path, "rb") as f:
                        data = f.read()
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except Exception as exc:
                    print(f"  [FRONTEND] Error serving {file_path}: {exc}")
                    self.send_error(500)
            else:
                self.send_error(404)

        def log_message(self, format, *args):  # silence access logs
            pass

    server = HTTPServer(("0.0.0.0", frontend_port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    project_root = Path(__file__).parent

    sep = "=" * 70
    print(sep)
    print("  ML-Based SOC Detector - Full Stack Launcher")
    print(sep)

    # ── Resolve ports ────────────────────────────────────────────────────────
    api_port      = find_available_port(API_PORT)
    # Always search for frontend AFTER api_port to avoid collisions
    frontend_port = find_available_port(max(FRONTEND_PORT, api_port + 1))
    # Proxy must avoid both api and frontend ports
    proxy_port    = find_available_port(max(PROXY_PORT, frontend_port + 1) if PROXY_PORT <= frontend_port else PROXY_PORT)

    print(f"\n  Backend  -> http://localhost:{api_port}")
    print(f"  Frontend -> http://localhost:{frontend_port}")
    print(f"  Proxy    -> localhost:{proxy_port}\n")
    print(sep)

    # ── Start backend (uvicorn) ──────────────────────────────────────────────
    print("\n[1/3] Starting Backend (uvicorn) ...")
    backend_cmd = [
        sys.executable, "-m", "uvicorn",
        "backend.api:app",
        "--host", "0.0.0.0",
        "--port", str(api_port),
    ]
    backend_proc = subprocess.Popen(
        backend_cmd,
        cwd=str(project_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stream_output(backend_proc, "BACKEND")
    print(f"  [OK] Backend PID {backend_proc.pid} - waiting for port {api_port} ...")

    if not wait_for_port(api_port, timeout=30):
        print(f"  [FAIL] Backend did not start within 30 s. Check logs above.")
        backend_proc.terminate()
        sys.exit(1)
    print(f"  [OK] Backend ready on http://localhost:{api_port}")

    # ── Start frontend (built-in HTTP server) ────────────────────────────────
    print("\n[2/3] Starting Frontend server ...")
    try:
        start_frontend_server(frontend_port, api_port)
        print(f"  [OK] Frontend ready on http://localhost:{frontend_port}")
    except Exception as exc:
        print(f"  [FAIL] Frontend failed: {exc}")
        backend_proc.terminate()
        sys.exit(1)

    # ── Start proxy server ──────────────────────────────────────────────────────
    print(f"\n[2.5/3] Starting HTTP Proxy on port {proxy_port} …")
    try:
        from backend.proxy import start_proxy
        proxy_thread = threading.Thread(
            target=start_proxy,
            kwargs={"host": "0.0.0.0", "port": proxy_port},
            daemon=True,
        )
        proxy_thread.start()
        time.sleep(1.2)
        if wait_for_port(proxy_port, timeout=10):
            print(f"  [OK] Proxy ready on http://localhost:{proxy_port}/stats")
        else:
            print(f"  [WARN] Proxy may not have started on port {proxy_port}")
    except Exception as exc:
        print(f"  [WARN] Proxy failed to start: {exc}")

    # ── Open browser ─────────────────────────────────────────────────────────
    print("\n[3/3] Opening browser ...")
    frontend_url = f"http://localhost:{frontend_port}"
    try:
        webbrowser.open(frontend_url)
        print(f"  [OK] Opened {frontend_url}")
    except Exception:
        print(f"  [INFO] Open manually: {frontend_url}")

    # ── Summary ──────────────────────────────────────────────────────────────
    print(f"\n{sep}")
    print("  RUNNING - both services are live in this terminal")
    print(sep)
    print(f"  Backend API  : http://localhost:{api_port}")
    print(f"  API Docs     : http://localhost:{api_port}/docs")
    print(f"  Frontend     : http://localhost:{frontend_port}")
    print(f"  HTTP Proxy   : localhost:{proxy_port}  (set in browser proxy settings)")
    print(f"  Proxy Stats  : http://localhost:{proxy_port}/stats")
    print(f"\n  Press Ctrl+C to stop everything.")
    print(f"{sep}\n")

    # ── Keep alive — stream backend logs until Ctrl+C ────────────────────────
    try:
        backend_proc.wait()
    except KeyboardInterrupt:
        print(f"\n{sep}")
        print("  Stopping services ...")
        backend_proc.terminate()
        try:
            backend_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            backend_proc.kill()
        print("  Done. Goodbye!")
        print(f"{sep}\n")
        sys.exit(0)


if __name__ == "__main__":
    main()

