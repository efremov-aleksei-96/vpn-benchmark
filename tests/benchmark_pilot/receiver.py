"""Bounded synthetic HTTPS fixture; never a public listener."""
import hashlib
import http.server
import json
import os
import re
import socket
import ssl
import sys
import threading
import time

MAX = 4 * 1024 * 1024
TOTAL = 128 * 1024 * 1024
LIMIT = 100
LOCK = threading.Lock()
used = 0
accepted = 0

def emit(**event):
    with LOCK:
        print(json.dumps(event, sort_keys=True), flush=True)

def payload(attempt, size):
    return hashlib.shake_256(attempt.encode("ascii")).digest(size)

def reserve(size):
    global used
    with LOCK:
        if used + size > TOTAL:
            return False
        used += size
        return True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def reply(self, code, body):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
    def handle_request(self, method):
        self.close_connection = True
        match = re.fullmatch(r"/(get|put|delay)/([0-9a-f]{32})/([1-9][0-9]{0,6})", self.path)
        if not match:
            self.reply(400, b"")
            return
        kind, ident, size = match.groups()
        size = int(size)
        role = self.server.role
        peer = self.client_address[0]
        if role == "decoy" or size > MAX or (kind == "put") != (method == "POST"):
            self.reply(400, b"")
            return
        if not reserve(size):
            self.reply(429, b"")
            return
        emit(event="begin", role=role, attempt=ident, peer=peer, kind=kind, size=size)
        expected = payload(ident, size)
        digest = hashlib.sha256(expected).hexdigest()
        if kind == "delay":
            time.sleep(2)
        try:
            if method == "POST":
                if (self.headers.get_all("Content-Length") != [str(size)]
                        or self.headers.get("Transfer-Encoding") is not None):
                    self.reply(400, b"")
                    return
                body = self.rfile.read(size)
                actual = hashlib.sha256(body).hexdigest()
                ok = len(body) == size and actual == digest
                self.reply(200 if ok else 422, actual.encode("ascii"))
                emit(event="receipt", role=role, attempt=ident, peer=peer,
                     kind=kind, size=len(body), digest=actual, ok=ok)
            else:
                self.reply(200, expected)
                emit(event="receipt", role=role, attempt=ident, peer=peer,
                     kind=kind, size=size, digest=digest, ok=True)
        except (OSError, TimeoutError):
            emit(event="aborted", role=role, attempt=ident, peer=peer, kind=kind)
    def do_GET(self):
        self.handle_request("GET")
    def do_POST(self):
        self.handle_request("POST")

class Server(http.server.HTTPServer):
    allow_reuse_address = False
    request_queue_size = 4
    def __init__(self, address, role, context):
        self.role = role
        self.context = context
        super().__init__((address, 443), Handler)
    def get_request(self):
        global accepted
        conn, peer = super().get_request()
        with LOCK:
            accepted += 1
            allowed = accepted <= LIMIT
        if not allowed:
            conn.close()
            raise OSError("connection cap")
        conn.settimeout(5)
        emit(event="accept", role=self.role, peer=peer[0])
        try:
            return self.context.wrap_socket(conn, server_side=True), peer
        except (OSError, ssl.SSLError):
            conn.close()
            raise OSError("TLS handshake failed") from None
    def handle_error(self, request, client_address):
        emit(event="handler_error", role=self.role)

def main():
    # The controller invokes this in its verified, unrouted synthetic namespace.
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("GITHUB_REPOSITORY") != "efremov-aleksei-96/vpn-benchmark"
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("PILOT_CONFIRMED") != "true"
            or os.environ.get("PILOT_BUDGET_CONFIRMED") != "true"):
        raise SystemExit(78)
    if len(sys.argv) != 3:
        raise SystemExit(78)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.load_cert_chain(sys.argv[1], sys.argv[2])
    servers = [Server("198.18.254." + suffix, role, ctx)
               for suffix, role in (("4", "receiver"), ("5", "decoy"), ("6", "canary"))]
    # Bind only fixed synthetic addresses, then drop privileges permanently.
    os.setgroups([])
    os.setgid(65532)
    os.setuid(65532)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    emit(event="ready")
    # Absolute lifetime cap; controller must verify normal termination independently.
    time.sleep(1500)

if __name__ == "__main__":
    main()
