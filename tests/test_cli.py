import json

import pytest

from reconkit.cli import main


def test_refuses_public_address_without_authorization(capsys):
    assert main(["8.8.8.8", "-p", "80"]) == 2
    err = capsys.readouterr().err
    assert "refusing to scan" in err and "--authorized" in err


def test_refuses_when_any_cidr_host_is_public(capsys):
    assert main(["8.8.8.0/30", "-p", "80"]) == 2


@pytest.mark.parametrize(
    "argv",
    [
        ["127.0.0.1", "-p", "abc"],
        ["127.0.0.1", "-p", "70000"],
        ["127.0.0.1", "-t", "0"],
        ["127.0.0.1", "--timeout", "0"],
        ["nonexistent.invalid"],
    ],
)
def test_bad_input_exits_2(argv, capsys):
    assert main(argv) == 2
    assert "error" in capsys.readouterr().err


def test_end_to_end_json_report(start_server, tmp_path, capsys):
    server = start_server(greeting=b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n")
    out = tmp_path / "nested" / "results.json"

    code = main(["127.0.0.1", "-p", f"{server.port}", "--timeout", "0.5", "--banner-wait", "0.5", "-o", str(out), "-q"])
    assert code == 0

    report = json.loads(out.read_text())
    assert report["tool"] == "reconkit"
    assert {"started_at", "finished_at", "duration_seconds", "options", "hosts"} <= set(report)
    host = report["hosts"][0]
    assert host["ip"] == "127.0.0.1"
    assert host["counts"] == {"open": 1, "closed": 0, "filtered": 0}
    entry = host["results"][0]
    assert entry["port"] == server.port and entry["state"] == "open"
    assert (entry["service"], entry["product"], entry["version"]) == ("ssh", "OpenSSH", "8.9p1")
    assert f"{server.port}/tcp" in capsys.readouterr().out


def test_include_closed_lists_closed_ports(closed_port, tmp_path):
    out = tmp_path / "r.json"
    assert main(["127.0.0.1", "-p", str(closed_port), "--include-closed", "-o", str(out), "-q"]) == 0
    result = json.loads(out.read_text())["hosts"][0]["results"][0]
    assert result["state"] == "closed"


def test_no_open_ports_message(closed_port, capsys):
    assert main(["127.0.0.1", "-p", str(closed_port), "-q"]) == 0
    assert "No open ports found" in capsys.readouterr().out


def test_cidr_scan_runs_discovery_and_scans_live_hosts(start_server, capsys):
    server = start_server(greeting=b"220 (vsFTPd 3.0.5)\r\n")
    assert main(["127.0.0.0/30", "-p", str(server.port), "--timeout", "0.5", "--banner-wait", "0.5"]) == 0
    captured = capsys.readouterr()
    assert "host(s) up" in captured.err
    assert "vsftpd 3.0.5" in captured.out


def test_top_flag_scans_common_ports(capsys):
    assert main(["127.0.0.1", "--top", "--timeout", "0.2", "--banner-wait", "0.2", "-q"]) == 0
