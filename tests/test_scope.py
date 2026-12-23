import socket
import pytest
from waspa.config import Settings
from waspa.scope import (
    ScopeError,
    assert_public_host,
    in_same_origin,
    resolve_scoped,
    validate_redirect_destination,
    validate_target,
)


def strict_settings():
    return Settings(
        frozenset({"localhost", "127.0.0.1"}),
        "",
        "./data/test.db",
        5,
        0,
        10,
        10,
        100000,
        "test",
        [],
        require_allowlist=True,
        allow_private_targets=False,
    )


def public_settings():
    return Settings(
        frozenset({"localhost", "127.0.0.1"}),
        "",
        "./data/test.db",
        5,
        0,
        10,
        10,
        100000,
        "test",
        [],
        require_allowlist=False,
        allow_private_targets=False,
    )


def fake_addrinfo(ip: str):
    def _resolve(_host, _port, type=0):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, 443, 0, 0) if ":" in ip else (ip, 443)
        return [(family, type, 0, "", sockaddr)]

    return _resolve


def test_allowlisted_host():
    assert validate_target("http://localhost/path", strict_settings()) == "http://localhost/path"


def test_reject_unlisted_host_when_strict():
    with pytest.raises(ScopeError):
        validate_target("https://example.org", strict_settings())


def test_public_host_permitted_with_global_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    assert validate_target("https://example.org/app", public_settings()) == "https://example.org/app"


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
    ],
)
def test_ssrf_blocks_non_public_ips(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", fake_addrinfo(ip))
    with pytest.raises(ScopeError):
        assert_public_host("public-alias.example.org", 443)


def test_reject_credentials_and_bad_scheme():
    with pytest.raises(ScopeError):
        validate_target("http://user:pass@localhost", strict_settings())
    with pytest.raises(ScopeError):
        validate_target("file:///etc/passwd", public_settings())


def test_same_origin_and_subdomain_scope():
    assert resolve_scoped("/next", "http://localhost/", strict_settings()) == "http://localhost/next"
    assert resolve_scoped("https://other.test/", "http://localhost/", strict_settings()) is None
    assert in_same_origin("http://localhost:80/a", "http://localhost/b") is True
    assert in_same_origin("https://api.example.com/v1", "https://example.com/", include_subdomains=True) is True
    assert in_same_origin("https://api.example.com/v1", "https://example.com/", include_subdomains=False) is False


def test_redirect_rejection_outside_scope(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_addrinfo("93.184.216.34"))
    with pytest.raises(ScopeError):
        validate_redirect_destination(
            "https://evil.example.net/steal",
            "https://example.org/login",
            public_settings(),
            scope_hosts=frozenset({"example.org"}),
        )
    assert (
        validate_redirect_destination(
            "/dashboard",
            "https://example.org/login",
            public_settings(),
            scope_hosts=frozenset({"example.org"}),
        )
        == "https://example.org/dashboard"
    )
