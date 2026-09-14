"""A local receiver for testing alert delivery. Development use only.

Prints whatever is POSTed to it and answers 200. Binds to loopback: this
exists to prove the delivery path works, not to be part of the platform.
"""

import json
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 9000


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")

        print(f"\n=== {datetime.now():%H:%M:%S}  POST {self.path} ===")
        try:
            print(json.dumps(json.loads(body), indent=2))
        except json.JSONDecodeError:
            print(body)

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"received": true}')

    def log_message(self, *args) -> None:
        """Silence the default per-request line; the body above is enough."""


if __name__ == "__main__":
    print(f"webhook receiver listening on http://127.0.0.1:{PORT} — Ctrl+C to stop")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()