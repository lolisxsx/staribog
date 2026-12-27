#!/usr/bin/env python3
"""HTTPS-сервер: TLS 1.2+, отдаёт цепочку leaf + intermediate."""
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CERTS = Path(__file__).parent / "certs"


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        body = f"Защищённое соединение: {self.connection.version()}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Strict-Transport-Security", "max-age=300")
        self.end_headers()
        self.wfile.write(body)


class TLSServer(ThreadingHTTPServer):
    def __init__(self, address, handler, context):
        super().__init__(address, handler)
        self.context = context

    def finish_request(self, request, client_address):
        # рукопожатие идёт в потоке клиента и не блокирует приём других
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as tls:
                super().finish_request(tls, client_address)
        except (ssl.SSLError, ConnectionError, TimeoutError) as exc:
            print(f"ошибка TLS от {client_address[0]}: {exc}", flush=True)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERTS / "fullchain.pem", CERTS / "server.key")
    with TLSServer(("127.0.0.1", port), Handler, context) as server:
        print(f"https://localhost:{port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Остановка")
