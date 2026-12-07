"""Test webhook receiver standing in for an IR team endpoint. Loopback only; verifies X-ADF-Signature if a secret is set."""
from __future__ import annotations

import hashlib
import hmac
import json
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .model import iso, utcnow


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):  # skip HTTPServer's reverse-DNS getfqdn()
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def make_server(bind: str, port: int, out: str, secret: str = "") -> _Server:
    if bind not in ("127.0.0.1", "::1"):
        raise SystemExit("adf sink binds loopback only")
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "adf-sink", ""

        def log_message(self, *_):
            pass

        def _record(self, rec):
            with lock, open(out, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")

        def _reply(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if n <= 0 or n > (1 << 20):
                return self._reply(413)
            body = self.rfile.read(n)
            verified = None
            if secret:
                ts, sig = self.headers.get("X-ADF-Timestamp", ""), self.headers.get("X-ADF-Signature", "")
                want = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
                verified = ts.isdigit() and abs(time.time() - int(ts)) < 300 and hmac.compare_digest(sig, want)
                if not verified:
                    self._record({"received_utc": iso(utcnow()), "rejected": "bad or stale signature"})
                    return self._reply(401)
            try:
                alert = json.loads(body)
            except ValueError:
                return self._reply(400)
            self._record({"received_utc": iso(utcnow()), "path": self.path[:100], "verified": verified, "alert": alert})
            self._reply(204)

    return _Server((bind, port), Handler)
