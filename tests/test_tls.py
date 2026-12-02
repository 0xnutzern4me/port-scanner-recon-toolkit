"""TLS banner grabbing against a throwaway self-signed certificate on localhost."""

import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from reconkit.scanner import OPEN, probe_port
from reconkit.targets import Target

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not available")


@pytest.fixture
def tls_server(tmp_path, monkeypatch):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(3)
                    tls.recv(2048)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nServer: SecureTest/1.0\r\n\r\n")
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr("reconkit.banner.TLS_PORTS", {port})
    monkeypatch.setattr("reconkit.banner.HTTP_PORTS", {port})
    yield port
    stop.set()
    sock.close()


def test_tls_handshake_and_http_probe(tls_server):
    result = probe_port(Target("127.0.0.1", "127.0.0.1"), tls_server, timeout=2, banner_wait=1)
    assert result.state == OPEN
    assert result.tls and result.tls.startswith("TLSv1")
    assert result.service == "http"
    assert (result.product, result.version) == ("SecureTest", "1.0")


def test_tls_port_with_plain_service_does_not_crash(start_server, monkeypatch):
    server = start_server(greeting=b"SSH-2.0-OpenSSH_9.0\r\n")
    monkeypatch.setattr("reconkit.banner.TLS_PORTS", {server.port})
    result = probe_port(Target("127.0.0.1", "127.0.0.1"), server.port, timeout=1, banner_wait=0.3)
    assert result.state == OPEN  # handshake fails gracefully; port still reported open
