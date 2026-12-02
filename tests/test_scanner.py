import socket

import pytest

from reconkit.scanner import CLOSED, FILTERED, OPEN, classify_connect_error, discover_hosts, probe_port, scan_host
from reconkit.targets import Target

LOCAL = Target(host="127.0.0.1", ip="127.0.0.1")


def test_detects_ssh_banner(start_server):
    server = start_server(greeting=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
    result = probe_port(LOCAL, server.port, timeout=1, banner_wait=1)
    assert result.state == OPEN
    assert result.service == "ssh"
    assert (result.product, result.version) == ("OpenSSH", "9.6p1")
    assert result.banner.startswith("SSH-2.0-OpenSSH_9.6p1")
    assert result.detection == "banner"
    assert result.latency_ms is not None


def test_http_probe_is_sent_on_http_ports(start_server, monkeypatch):
    # make the fake server's port count as an "HTTP port" so the HEAD probe is used
    server = start_server(
        respond_to_http=True,
        http_response=b"HTTP/1.1 200 OK\r\nServer: TestHTTPd/2.5\r\nContent-Length: 0\r\n\r\n",
    )
    monkeypatch.setattr("reconkit.banner.HTTP_PORTS", {server.port})
    result = probe_port(LOCAL, server.port, timeout=1, banner_wait=1)
    assert result.state == OPEN
    assert result.service == "http"
    assert (result.product, result.version) == ("TestHTTPd", "2.5")


def test_silent_service_is_open_without_banner(start_server):
    server = start_server()
    result = probe_port(LOCAL, server.port, timeout=1, banner_wait=0.3)
    assert result.state == OPEN
    assert result.banner is None
    assert result.service == "unknown"


def test_no_banner_mode_skips_grabbing(start_server):
    server = start_server(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
    result = probe_port(LOCAL, server.port, timeout=1, grab=False)
    assert result.state == OPEN
    assert result.banner is None


def test_closed_port(closed_port):
    assert probe_port(LOCAL, closed_port, timeout=1).state == CLOSED


@pytest.mark.parametrize(
    "exc,state",
    [
        (ConnectionRefusedError(), CLOSED),
        (ConnectionResetError(), CLOSED),
        (socket.timeout(), FILTERED),
        (TimeoutError(), FILTERED),
        (OSError(113, "No route to host"), FILTERED),
    ],
)
def test_error_classification(exc, state):
    assert classify_connect_error(exc) == state


def test_scan_host_finds_only_the_open_ports_among_many(start_server):
    ssh = start_server(greeting=b"SSH-2.0-OpenSSH_8.9\r\n")
    ftp = start_server(greeting=b"220 (vsFTPd 3.0.5)\r\n")
    ports = sorted({ssh.port, ftp.port} | set(range(1, 150)))
    results = scan_host(LOCAL, ports, timeout=0.5, threads=50, banner_wait=0.5)

    assert [r.port for r in results] == ports  # complete and sorted
    open_ports = {r.port: r for r in results if r.state == OPEN}
    assert set(open_ports) >= {ssh.port, ftp.port}
    assert open_ports[ssh.port].service == "ssh"
    assert open_ports[ftp.port].service == "ftp"


def test_scan_reports_progress(closed_port):
    calls = []
    scan_host(LOCAL, range(closed_port, closed_port + 5), timeout=0.2, progress=lambda d, t: calls.append((d, t)))
    assert calls[-1] == (5, 5) and len(calls) == 5


def test_threads_do_not_lose_results(closed_port):
    ports = list(range(20000, 20300))
    results = scan_host(LOCAL, ports, timeout=0.2, threads=200)
    assert len(results) == 300 and len({r.port for r in results}) == 300


def test_empty_port_list():
    assert scan_host(LOCAL, []) == []


def test_discover_hosts_keeps_live_localhost():
    live = discover_hosts([LOCAL], timeout=0.3)
    assert [t.ip for t in live] == ["127.0.0.1"]
