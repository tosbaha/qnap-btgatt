#!/usr/bin/env python3
"""
relay_echo_server.py — a tiny HTTP server shaped for btgatt's relay channel.
"""

import argparse
import html
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode, urlparse


def form_page(title, fields, action="/echo", method="POST"):
    inputs = "\n".join(
        f'  <input type="hidden" name="{html.escape(str(name))}" '
        f'value="{html.escape(str(value))}">'
        for name, value in fields
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body>
<h1>{html.escape(title)}</h1>
<form action="{html.escape(action)}" method="{html.escape(method)}">
{inputs}
</form>
</body></html>
""".encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "RelayEcho/1.0"

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/redirect":
            data = dict(parse_qsl(parsed.query)).get("data", "")
            self._send(302, b"", extra={"Location": "/landed?" + urlencode({"data": data})})
            return
        if parsed.path.startswith("/length/"):
            try:
                n = int(parsed.path.rsplit("/", 1)[1])
            except ValueError:
                n = 0
            self._send(200, b"x" * max(0, min(n, 262144)), "text/plain")
            return
        if parsed.path == "/landed":
            data = dict(parse_qsl(parsed.query)).get("data", "")
            self._send(200, form_page("Landed", [("landed_data", data)]))
            return
        self._send(200, form_page("Relay echo server", [
            ("message", "hello from relay_echo_server"),
            ("path", self.path),
            ("remote_addr", self.client_address[0]),
            ("server_time", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        ]))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        fields = [("received_bytes", str(len(raw)))]
        fields += parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True)
        fields += [("content_type", self.headers.get("Content-Type", ""))]
        self._send(200, form_page("Relay echo response", fields))

    def log_message(self, fmt, *args):
        print(f"{self.client_address[0]} - {fmt % args}", flush=True)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bind", default="0.0.0.0", help="address to bind (default: all)")
    ap.add_argument("--port", type=int, default=58081)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"serving on http://{args.bind}:{args.port}/", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
