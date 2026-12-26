"""IP 归属与 TLS 证书采集的离线测试。"""

from __future__ import annotations

import json
import ssl
import threading
import time
from datetime import datetime

import pytest

from conftest import FakeResponse
from core import domain_whois, ipgeo, tls


# ---- IP 归属 -----------------------------------------------------------------


def test_collect_ip_from_ip_api(router):
    router.add_json(
        "http://ip-api.com/json/1.2.3.4",
        {
            "status": "success",
            "query": "1.2.3.4",
            "country": "United States",
            "countryCode": "US",
            "regionName": "New Jersey",
            "city": "Newark",
            "isp": "Cloudflare, Inc.",
            "as": "AS13335 CLOUDFLARENET",
            "asname": "CLOUDFLARENET",
        },
    )
    result = ipgeo.collect_ip("1.2.3.4")
    assert result["asn"] == "AS13335"
    assert result["as_name"] == "CLOUDFLARENET"
    assert result["country"] == "United States"
    assert result["city"] == "Newark"
    assert result["source"] == "ip-api"
    assert result["error"] is None


def test_collect_ip_falls_back_to_ipinfo(router):
    """ip-api 挂了要能落到 ipinfo。"""
    router.add("http://ip-api.com/json/5.6.7.8", status=502, text="bad gateway")
    router.add_json(
        "https://ipinfo.io/5.6.7.8/json",
        {"ip": "5.6.7.8", "country": "DE", "region": "Berlin", "city": "Berlin",
         "org": "AS3320 Deutsche Telekom AG"},
    )
    result = ipgeo.collect_ip("5.6.7.8")
    assert result["source"] == "ipinfo"
    assert result["asn"] == "AS3320"
    assert result["isp"] is None


def test_collect_ip_all_providers_down_degrades(router):
    result = ipgeo.collect_ip("9.9.9.9")
    assert result["ip"] == "9.9.9.9"
    assert result["error"] == "all geo lookup providers failed"
    assert result["asn"] is None


def test_private_ip_skips_network_entirely(router):
    result = ipgeo.collect_ip("192.168.1.10")
    assert result["is_private"] is True
    assert result["version"] == 4
    # 私有地址不该发任何请求
    assert router.calls == []


def test_ipv6_version_detected(router):
    router.add_json(
        "http://ip-api.com/json/2001:db8::1",
        {"status": "success", "query": "2001:db8::1", "country": "NL"},
    )
    result = ipgeo.collect_ip("2001:db8::1")
    assert result["version"] == 6


def test_domain_target_resolves_first(router):
    """传域名时要先解析成 IP 再查归属。"""
    def handler(url, params):
        if "dns-query" in url:
            data = ["8.8.4.4"] if params.get("type") == "A" else []
            return FakeResponse(200, json.dumps(
                {"Status": 0, "Answer": [{"data": v} for v in data]}
            ))
        return None

    router.add_handler(handler)
    router.add_json(
        "http://ip-api.com/json/8.8.4.4",
        {"status": "success", "query": "8.8.4.4", "as": "AS15169 Google LLC"},
    )
    result = ipgeo.collect_ip("some.example")
    assert result["ip"] == "8.8.4.4"
    assert result["asn"] == "AS15169"


def test_unresolvable_domain_degrades(router):
    result = ipgeo.collect_ip("no-dns.example")
    assert result["error"] == "could not resolve domain to an IPv4 address"


def test_parse_asn_edge_cases():
    assert ipgeo._parse_asn(None) == {"asn": None, "as_name": None, "as_org": None}
    assert ipgeo._parse_asn("AS15169 Google LLC")["asn"] == "AS15169"
    assert ipgeo._parse_asn("not-an-asn")["asn"] is None


def test_ipgeo_empty_shape():
    assert ipgeo.empty("1.1.1.1")["ip"] == "1.1.1.1"
    assert ipgeo.empty("1.1.1.1", "boom")["error"] == "boom"


# ---- TLS --------------------------------------------------------------------


def _cert(**overrides):
    base = {
        "issuer": ((("commonName", "Test CA"),), (("organizationName", "Test Org"),)),
        "subject": ((("commonName", "example.com"),),),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
        "notBefore": "Nov 24 23:48:34 2026 GMT",
        "notAfter": "Feb 22 23:53:08 2027 GMT",
    }
    base.update(overrides)
    return base


def test_build_cert_fields():
    result = tls._build("example.com", _cert(), trusted=True)
    assert result["ok"] is True
    assert result["trusted"] is True
    assert result["issuer"] == "Test CA"
    assert result["issuer_org"] == "Test Org"
    assert result["subject"] == "example.com"
    assert result["san"] == ["example.com", "*.example.com"]
    assert result["san_count"] == 2
    assert result["not_after"].startswith("2027-02-22")
    assert isinstance(result["days_remaining"], int)
    assert result["is_expired"] is False


def test_build_cert_handles_ip_san():
    cert = _cert(subjectAltName=(("IP Address", "1.2.3.4"),))
    result = tls._build("h.example", cert, trusted=True)
    assert result["san"] == ["IP:1.2.3.4"]


def test_expired_cert_flagged():
    cert = _cert(notBefore="Jan  1 00:00:00 2020 GMT",
                 notAfter="Jan  1 00:00:00 2021 GMT")
    result = tls._build("h.example", cert, trusted=True)
    assert result["is_expired"] is True
    assert result["days_remaining"] < 0


@pytest.mark.parametrize(
    "text",
    ["Nov 24 23:48:34 2026 GMT", "Nov  4 23:48:34 2026 GMT"],
)
def test_parse_cert_time_formats(text):
    assert tls._parse_cert_time(text) is not None


def test_parse_cert_time_garbage():
    assert tls._parse_cert_time("not a date") is None
    assert tls._parse_cert_time("") is None


def test_tls_empty_shape():
    result = tls.empty("h.example", "timed out")
    assert result["ok"] is False
    assert result["error"] == "timed out"
    assert result["san"] == []
    assert result["days_remaining"] is None


def test_is_expiring_soon():
    assert tls.is_expiring_soon({"days_remaining": 10}) is True
    assert tls.is_expiring_soon({"days_remaining": 60}) is False
    # 拿不到剩余天数时不该误报
    assert tls.is_expiring_soon({"days_remaining": None}) is False


def test_collect_tls_unreachable_host_degrades():
    """连不上必须返回 ok=false，而不是抛异常。"""
    result = tls.collect_tls("nonexistent-host-xyz.example", timeout=0.5)
    assert result["ok"] is False
    assert result["error"]
    assert result["host"] == "nonexistent-host-xyz.example"


def test_collect_tls_empty_host():
    result = tls.collect_tls("")
    assert result["ok"] is False
    assert result["error"] == "empty host"


@pytest.mark.parametrize("port", [0, -1, 65536, 70000, "abc", None, True])
def test_collect_tls_invalid_port_returns_empty_error(port):
    """直接调用也要防御非法端口：返回 empty() 错误，不发起连接。"""
    result = tls.collect_tls("example.com", port=port)
    assert result["ok"] is False
    assert result["host"] == "example.com"
    assert "port" in result["error"].lower()
    assert result["issuer"] is None


def test_collect_tls_extracts_host_from_url_and_ipv6(monkeypatch):
    seen = {}

    def fake_handshake(host, port, timeout, verify):
        seen["host"] = host
        seen["port"] = port
        return {}, b""

    monkeypatch.setattr(tls, "_handshake", fake_handshake)
    result = tls.collect_tls("https://user@[2001:db8::1]:8443/path", port=443)
    assert seen["host"] == "2001:db8::1"
    assert seen["port"] == 443
    assert result["host"] == "2001:db8::1"


def test_collect_tls_verification_error_path(monkeypatch):
    """校验收失败时退回 CERT_NONE，若无法解析 DER 要如实标记 trusted=False。"""
    class FakeSSLError(ssl.SSLCertVerificationError):
        verify_message = "self signed certificate"

    def boom(host, port, timeout, verify):
        if verify:
            raise FakeSSLError("self signed certificate")
        return {}, b"\x30\x00der-bytes"

    monkeypatch.setattr(tls, "_handshake", boom)
    monkeypatch.setattr(tls, "_decode_der", lambda host, der: None)
    result = tls.collect_tls("selfsigned.example")
    assert result["ok"] is False
    assert result["trusted"] is False
    assert "no decoder available" in result["error"]


# ---- WHOIS ------------------------------------------------------------------


def test_collect_whois_maps_fields_and_passes_timeout(monkeypatch):
    class FakeWhois:
        domain_name = "example.com"
        registrar = "Example Registrar"
        creation_date = [datetime(1995, 8, 14), datetime(1995, 8, 14)]
        expiration_date = datetime(2027, 8, 13)
        updated_date = datetime(2026, 1, 1)
        status = ["clientTransferProhibited"]
        name_servers = ["A.IANA-SERVERS.NET", "B.IANA-SERVERS.NET"]
        emails = "admin@example.com"
        phone = None
        org = "Example Org"
        country = "US"
        state = "CA"
        city = "LA"

    seen = {}

    def fake(domain, timeout=None):
        seen["domain"] = domain
        seen["timeout"] = timeout
        return FakeWhois()

    monkeypatch.setattr(domain_whois.whois, "whois", fake)
    result = domain_whois.collect_whois("https://example.com/", timeout=3.5)

    assert result["domain"] == "example.com"
    assert result["registrar"] == "Example Registrar"
    assert result["creation_date"] == "1995-08-14 00:00:00"
    assert result["expiration_date"] == "2027-08-13 00:00:00"
    assert result["name_servers"] == "A.IANA-SERVERS.NET, B.IANA-SERVERS.NET"
    assert result["phone"] == ""
    assert result["org"] == "Example Org"
    assert "error" not in result
    assert seen == {"domain": "example.com", "timeout": 3.5}


@pytest.mark.parametrize(
    "target, expected_domain",
    [
        ("https://example.com/path?x=1", "example.com"),
        ("https://example.com:8443/path?query=1#frag", "example.com"),
        ("https://user:pass@example.com:8443/p?q=1", "example.com"),
        ("HTTPS://Example.COM/Path?Q=1", "example.com"),
        ("http://user@sub.example.com:8080/", "sub.example.com"),
        ("example.com/only-path", "example.com"),
    ],
)
def test_collect_whois_extracts_bare_domain_from_url(monkeypatch, target, expected_domain):
    seen = {}

    class FakeWhois:
        domain_name = None
        registrar = "Example Registrar"
        creation_date = None
        expiration_date = None
        updated_date = None
        status = None
        name_servers = None
        emails = None
        phone = None
        org = None
        country = None
        state = None
        city = None

    def fake(domain, timeout=None):
        seen["domain"] = domain
        obj = FakeWhois()
        obj.domain_name = expected_domain
        return obj

    monkeypatch.setattr(domain_whois.whois, "whois", fake)
    result = domain_whois.collect_whois(target, timeout=1.0)
    assert seen["domain"] == expected_domain
    assert result["domain"] == expected_domain
    assert result["registrar"] == "Example Registrar"
    assert "error" not in result


def test_collect_whois_times_out_without_blocking(monkeypatch):
    """注册局无响应时必须在超时后降级为 error=timed out，而不是一直挂着。"""
    release = threading.Event()

    def slow(domain, timeout=None):
        release.wait(5)
        return object()

    monkeypatch.setattr(domain_whois.whois, "whois", slow)
    started = time.monotonic()
    try:
        result = domain_whois.collect_whois("slow.example", timeout=0.05)
    finally:
        release.set()
    elapsed = time.monotonic() - started

    assert result == {"error": "timed out", "domain": "slow.example"}
    assert elapsed < 1.0


def test_collect_whois_tolerates_old_signature_without_timeout(monkeypatch):
    """旧版 python-whois 没有 timeout 参数时仍能正常调用。"""
    class LegacyResult:
        domain_name = "legacy.example"
        registrar = "Legacy Registrar"
        creation_date = None
        expiration_date = None
        updated_date = None
        status = None
        name_servers = None
        emails = None
        phone = None
        org = None
        country = None
        state = None
        city = None

    def legacy(domain):
        assert domain == "legacy.example"
        return LegacyResult()

    monkeypatch.setattr(domain_whois.whois, "whois", legacy)
    result = domain_whois.collect_whois("legacy.example", timeout=1.0)
    assert result["domain"] == "legacy.example"
    assert result["registrar"] == "Legacy Registrar"
    assert "error" not in result


def test_collect_whois_exception_degrades(monkeypatch):
    def boom(domain, timeout=None):
        raise RuntimeError("registry unreachable")

    monkeypatch.setattr(domain_whois.whois, "whois", boom)
    result = domain_whois.collect_whois("x.example")
    assert result == {"error": "registry unreachable", "domain": "x.example"}
