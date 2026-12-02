"""Local fake services so the scanner is tested only against 127.0.0.1."""

import socket
import threading

import pytest


class FakeServer:
    """A tiny TCP server on an ephemeral localhost port."""

    def __init__(self, greeting: bytes = b"", respond_to_http: bool = False, http_response: bytes = b""):
        self.greeting = greeting
        self.respond_to_http = respond_to_http
        self.http_response = http_response
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(3)
            if self.greeting:
                conn.sendall(self.greeting)
            if self.respond_to_http:
                conn.recv(2048)
                conn.sendall(self.http_response)
            else:
                # stay silent but keep the connection open briefly
                try:
                    conn.recv(1)
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self._stop.set()
        self.sock.close()


@pytest.fixture
def start_server():
    servers = []

    def _start(**kwargs):
        server = FakeServer(**kwargs)
        servers.append(server)
        return server

    yield _start
    for server in servers:
        server.close()


@pytest.fixture
def closed_port():
    """A port that was free a moment ago, so nothing is listening on it."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
