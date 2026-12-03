"""Loopback HTTPS fixture used by the disposable Windows CI runner."""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Portal(BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/malformed":
            self.connection.sendall(b"this is not an HTTP response\r\n")
            return
        code = {"/": 200, "/staff": 403, "/moved": 302, "/down": 503}.get(self.path, 404)
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "/")
        self.end_headers()


cert, key, port_file = sys.argv[1:]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
with HTTPServer(("127.0.0.1", 0), Portal) as server:
    server.socket = context.wrap_socket(server.socket, server_side=True)
    Path(port_file).write_text(json.dumps({"port": server.server_port}))
    server.serve_forever()
