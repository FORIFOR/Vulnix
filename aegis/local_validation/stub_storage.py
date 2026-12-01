"""A loopback stand-in for Cloud Storage (STORAGE_EMULATOR_HOST) in the isolated copy: it holds nothing and answers at
once, so an app's file clean-up does not wait for retries against a closed port. Uploads are accepted and forgotten;
reads and deletes of objects say "not found"; listings are empty. Standard library only.

    python3 -m aegis.local_validation.stub_storage 9023
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        while n > 0:
            chunk = self.rfile.read(min(n, 65536))
            if not chunk:
                break
            n -= len(chunk)

    def do_GET(self):
        path = urlsplit(self.path).path.rstrip("/")
        if path.endswith("/o") or path.endswith("/b"):
            return self._send(200, {"kind": "storage#objects", "items": []})
        self._send(404, {"error": {"code": 404, "message": "Not Found (isolated copy: no stored files)"}})

    def do_DELETE(self):
        self._send(404, {"error": {"code": 404, "message": "Not Found"}})

    def do_POST(self):
        self._drain()
        q = parse_qs(urlsplit(self.path).query)
        self._send(200, {"kind": "storage#object", "name": (q.get("name") or ["synthetic"])[0], "size": "0", "bucket": "synthetic"})

    do_PUT = do_PATCH = do_POST


def main(argv: list[str] | None = None) -> None:
    port = int((argv or sys.argv[1:])[0])
    ThreadingHTTPServer(("127.0.0.1", port), Stub).serve_forever()


if __name__ == "__main__":
    main()
