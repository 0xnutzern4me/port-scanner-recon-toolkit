import pytest

from reconkit.services import identify


@pytest.mark.parametrize(
    "banner,expected_service,expected_product,expected_version",
    [
        ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "ssh", "OpenSSH", "8.9p1"),
        ("SSH-2.0-dropbear_2022.83", "ssh", "dropbear", "2022.83"),
        ("HTTP/1.1 200 OK | Server: nginx/1.24.0 | Content-Type: text/html", "http", "nginx", "1.24.0"),
        ("HTTP/1.0 404 Not Found | Server: Apache/2.4.58 (Ubuntu)", "http", "Apache", "2.4.58"),
        ("HTTP/1.1 200 OK", "http", None, None),
        ("220 (vsFTPd 3.0.5)", "ftp", "vsftpd", "3.0.5"),
        ("220 mail.example.com ESMTP Postfix (Ubuntu)", "smtp", "Postfix", None),
        ("+OK Dovecot ready.", "pop3", "Dovecot", None),
        ("* OK [CAPABILITY IMAP4rev1] Dovecot ready.", "imap", "Dovecot", None),
        ("RFB 003.008", "vnc", None, "003.008"),
        ("-ERR unknown command 'HEAD'", "redis", None, None),
    ],
)
def test_text_banner_signatures(banner, expected_service, expected_product, expected_version):
    info = identify(12345, banner)
    assert info.name == expected_service
    assert info.product == expected_product
    assert info.version == expected_version
    assert info.method == "banner"


def test_mysql_handshake_is_recognised():
    packet = b"\x4a\x00\x00\x00\x0a" + b"8.0.36-0ubuntu0.22.04.1\x00" + b"\x01\x02\x03\x04"
    info = identify(3307, "garbage", packet)
    assert (info.name, info.product, info.version, info.method) == ("mysql", "MySQL", "8.0.36", "banner")


def test_mariadb_handshake_is_recognised():
    packet = b"\x4a\x00\x00\x00\x0a" + b"10.11.6-MariaDB-0+deb12u1\x00" + b"\x01\x02"
    assert identify(3306, "", packet).product == "MariaDB"


def test_telnet_negotiation_bytes():
    assert identify(2323, "", b"\xff\xfd\x18\xff\xfd\x20").name == "telnet"


def test_falls_back_to_port_number_when_no_banner():
    info = identify(443, "")
    assert (info.name, info.method) == ("https", "port")


def test_unknown_port_and_no_banner():
    info = identify(40001, "")
    assert (info.name, info.method) == ("unknown", "unknown")


def test_unrecognised_banner_falls_back_to_port_guess():
    assert identify(22, "totally custom protocol").name == "ssh"
