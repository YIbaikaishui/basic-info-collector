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
    # country 统一为英文全名，country_code 为 ISO2
    assert result["country"] == "Germany"
    assert result["country_code"] == "DE"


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
    assert result["error"] == "could not resolve domain to an IPv4 or IPv6 address"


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


# ---- B1-9 TLS 精硬：协议/密码套件、到期分桶、decoder、时间解析 ------------------

import sys
import types
from datetime import timedelta, timezone


def test_build_cert_includes_transport_fields_and_decoder():
    handshake = {
        "cert": _cert(),
        "der": b"",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cipher_protocol": "TLSv1.3",
        "cipher_bits": 256,
        "weak_protocol": False,
    }
    result = tls._build("example.com", _cert(), trusted=True, handshake=handshake)
    assert result["tls_version"] == "TLSv1.3"
    assert result["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert result["cipher_protocol"] == "TLSv1.3"
    assert result["cipher_bits"] == 256
    assert result["weak_protocol"] is False
    assert result["decoder"] == "ssl"


def test_build_cert_without_handshake_has_empty_transport():
    result = tls._build("example.com", _cert(), trusted=True)
    assert result["tls_version"] is None
    assert result["cipher_suite"] is None
    assert result["cipher_protocol"] is None
    assert result["cipher_bits"] is None
    assert result["weak_protocol"] is None
    assert result["decoder"] == "ssl"


def test_tls_empty_shape_includes_new_fields():
    result = tls.empty("h.example", "timed out")
    for key in ("tls_version", "cipher_suite", "cipher_protocol", "cipher_bits",
                "weak_protocol", "not_yet_valid"):
        assert key in result
        assert result[key] is None
    assert result["expiry_bucket"] == "unknown"
    assert result["decoder"] == "none"


@pytest.mark.parametrize(
    "days, expected",
    [
        (None, "unknown"),
        (-1, "expired"),
        (0, "critical"),
        (6, "critical"),
        (7, "warning"),
        (29, "warning"),
        (30, "ok"),
        (365, "ok"),
    ],
)
def test_expiry_bucket_boundaries(days, expected):
    assert tls.expiry_bucket(days) == expected


def _cert_time(dt: datetime) -> str:
    from email.utils import format_datetime

    return format_datetime(dt, usegmt=True)


def test_build_cert_expiry_bucket_and_not_yet_valid():
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    fresh = tls._build(
        "h.example",
        _cert(notBefore=_cert_time(now + timedelta(days=5)),
              notAfter=_cert_time(now + timedelta(days=3))),
        trusted=True,
    )
    assert fresh["not_yet_valid"] is True
    assert fresh["expiry_bucket"] == "critical"
    assert fresh["is_expired"] is False

    warning = tls._build(
        "h.example",
        _cert(notBefore=_cert_time(now - timedelta(days=10)),
              notAfter=_cert_time(now + timedelta(days=15))),
        trusted=True,
    )
    assert warning["not_yet_valid"] is False
    assert warning["expiry_bucket"] == "warning"

    expired = tls._build(
        "h.example",
        _cert(notBefore=_cert_time(now - timedelta(days=30)),
              notAfter=_cert_time(now - timedelta(days=2))),
        trusted=True,
    )
    assert expired["is_expired"] is True
    assert expired["expiry_bucket"] == "expired"


def test_parse_cert_time_rfc2822_and_garbage():
    from datetime import timezone

    parsed = tls._parse_cert_time("Tue, 24 Nov 2026 23:48:34 GMT")
    assert parsed is not None
    assert parsed.year == 2026 and parsed.month == 11 and parsed.day == 24
    assert parsed.tzinfo == timezone.utc
    assert tls._parse_cert_time("not a date") is None
    assert tls._parse_cert_time("") is None
    assert tls._parse_cert_time(None) is None


def test_handshake_extracts_transport_details(monkeypatch):
    class FakeTLSSock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def getpeercert(self, binary_form=False):
            return b"der-bytes" if binary_form else _cert()

        def version(self):
            return "TLSv1"

        def cipher(self):
            return ("TLS_RSA_WITH_AES_128_CBC_SHA", "TLSv1", 128)

    class FakeContext:
        check_hostname = True
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            return FakeTLSSock()

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(tls.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(tls.socket, "create_connection", lambda *a, **k: FakeConn())
    result = tls._handshake("example.com", 443, 5.0, True)
    assert result["tls_version"] == "TLSv1"
    assert result["weak_protocol"] is True
    assert result["cipher_suite"] == "TLS_RSA_WITH_AES_128_CBC_SHA"
    assert result["cipher_protocol"] == "TLSv1"
    assert result["cipher_bits"] == 128
    assert result["cert"]["notAfter"] == "Feb 22 23:53:08 2027 GMT"
    assert result["der"] == b"der-bytes"


def test_collect_tls_trusted_path_carries_transport(monkeypatch):
    handshake = {
        "cert": _cert(),
        "der": b"",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "cipher_protocol": "TLSv1.3",
        "cipher_bits": 256,
        "weak_protocol": False,
    }
    monkeypatch.setattr(tls, "_handshake", lambda *a, **k: handshake)
    result = tls.collect_tls("example.com")
    assert result["ok"] is True
    assert result["trusted"] is True
    assert result["decoder"] == "ssl"
    assert result["tls_version"] == "TLSv1.3"
    assert result["cipher_bits"] == 256
    assert result["weak_protocol"] is False


def test_collect_tls_untrusted_retry_merges_transport(monkeypatch):
    class FakeSSLError(ssl.SSLCertVerificationError):
        verify_message = "self signed certificate"

    def fake_handshake(host, port, timeout, verify):
        if verify:
            raise FakeSSLError("self signed certificate")
        return {
            "cert": {},
            "der": b"der",
            "tls_version": "TLSv1.2",
            "cipher_suite": "ECDHE-RSA-AES256-GCM-SHA384",
            "cipher_protocol": "TLSv1.2",
            "cipher_bits": 256,
            "weak_protocol": False,
        }

    decoded = {
        "host": "h.example", "ok": True, "trusted": False, "issuer": "CA",
        "issuer_org": None, "subject": "h.example", "san": [], "san_count": 0,
        "not_before": None, "not_after": None, "days_remaining": None,
        "is_expired": None, "not_yet_valid": None, "expiry_bucket": "unknown",
        "error": None, "decoder": "cryptography", "tls_version": None,
        "cipher_suite": None, "cipher_protocol": None, "cipher_bits": None,
        "weak_protocol": None,
    }
    monkeypatch.setattr(tls, "_handshake", fake_handshake)
    monkeypatch.setattr(tls, "_decode_der", lambda host, der: dict(decoded))
    result = tls.collect_tls("h.example")
    assert result["ok"] is True
    assert result["trusted"] is False
    assert result["decoder"] == "cryptography"
    assert result["tls_version"] == "TLSv1.2"
    assert result["cipher_suite"] == "ECDHE-RSA-AES256-GCM-SHA384"
    assert result["verification_error"] == "certificate not trusted: self signed certificate"


def test_collect_tls_no_decoder_error_includes_install_hint(monkeypatch):
    class FakeSSLError(ssl.SSLCertVerificationError):
        verify_message = "self signed certificate"

    def fake_handshake(host, port, timeout, verify):
        if verify:
            raise FakeSSLError("self signed certificate")
        return {"cert": {}, "der": b"der"}

    monkeypatch.setattr(tls, "_handshake", fake_handshake)
    monkeypatch.setattr(tls, "_decode_der", lambda host, der: None)
    monkeypatch.setattr(tls, "_cryptography_available", lambda: False)
    result = tls.collect_tls("h.example")
    assert result["ok"] is False
    assert result["decoder"] == "none"
    assert "no decoder available" in result["error"]
    assert "pip install cryptography" in result["error"]


def test_decode_der_rejects_garbage():
    assert tls._decode_der("h.example", b"not a certificate") is None


def test_decode_der_supports_old_and_new_cryptography_attributes(monkeypatch):
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)

    class OldOid:
        dotted_string = "2.5.4.3"

    class OldAttr:
        oid = OldOid()
        value = "Legacy CA"

    class OldName(list):
        pass

    class FakeCert:
        issuer = OldName([
            OldAttr(),
            types.SimpleNamespace(
                oid=types.SimpleNamespace(_name=None, name="organizationName", dotted_string="2.5.4.10"),
                value="Legacy Org",
            ),
        ])
        subject = [types.SimpleNamespace(oid=types.SimpleNamespace(dotted_string="2.5.4.3"), value="example.com")]
        # 只有旧版 naive UTC 属性，没有 *_utc
        not_valid_before = now - timedelta(days=10)
        not_valid_after = now + timedelta(days=100)

        class extensions:
            @staticmethod
            def get_extension_for_class(cls):
                raise LookupError("no SAN")

    fake_x509 = types.ModuleType("cryptography.x509")
    fake_x509.load_der_x509_certificate = lambda der, backend: FakeCert()
    fake_x509.SubjectAlternativeName = object
    fake_x509.DNSName = type("DNSName", (), {})
    fake_x509.IPAddress = type("IPAddress", (), {})
    fake_crypto = types.ModuleType("cryptography")
    fake_crypto.x509 = fake_x509
    fake_hazmat = types.ModuleType("cryptography.hazmat")
    fake_backends = types.ModuleType("cryptography.hazmat.backends")
    fake_backends.default_backend = lambda: object()
    fake_hazmat.backends = fake_backends
    fake_crypto.hazmat = fake_hazmat
    monkeypatch.setitem(sys.modules, "cryptography", fake_crypto)
    monkeypatch.setitem(sys.modules, "cryptography.x509", fake_x509)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat", fake_hazmat)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.backends", fake_backends)

    result = tls._decode_der("example.com", b"der")
    assert result is not None
    assert result["issuer"] == "Legacy CA"
    assert result["issuer_org"] == "Legacy Org"
    assert result["subject"] == "example.com"
    assert result["decoder"] == "cryptography"
    assert result["trusted"] is False
    assert result["expiry_bucket"] == "ok"
    assert result["not_yet_valid"] is False
    assert result["days_remaining"] is not None
    assert 98 <= result["days_remaining"] <= 100
    assert result["not_before"].endswith("+00:00")


# ---- B1-12 IP 归属准确性 / IPv6 兜底 ------------------------------------------


def test_country_name_normalizes_and_falls_back():
    assert ipgeo.country_name("de") == "Germany"
    assert ipgeo.country_name("US") == "United States"
    assert ipgeo.country_name(None) is None
    assert ipgeo.country_name("") is None
    assert ipgeo.country_name("Z9") == "Z9"


def test_ipinfo_unknown_country_code_falls_back_to_code(router):
    router.add("http://ip-api.com/json/5.6.7.9", status=502, text="bad gateway")
    router.add_json(
        "https://ipinfo.io/5.6.7.9/json",
        {"ip": "5.6.7.9", "country": "XZ", "org": "AS64500 Example"},
    )
    result = ipgeo.collect_ip("5.6.7.9")
    assert result["source"] == "ipinfo"
    assert result["country"] == "XZ"
    assert result["country_code"] == "XZ"


def test_ipinfo_lowercase_country_code_is_uppercased(router):
    router.add("http://ip-api.com/json/5.6.7.10", status=502, text="bad gateway")
    router.add_json(
        "https://ipinfo.io/5.6.7.10/json",
        {"ip": "5.6.7.10", "country": "jp"},
    )
    result = ipgeo.collect_ip("5.6.7.10")
    assert result["country"] == "Japan"
    assert result["country_code"] == "JP"


def test_ip_api_fills_country_from_country_code(router):
    router.add_json(
        "http://ip-api.com/json/1.2.3.5",
        {"status": "success", "query": "1.2.3.5", "countryCode": "JP"},
    )
    result = ipgeo.collect_ip("1.2.3.5")
    assert result["country"] == "Japan"
    assert result["country_code"] == "JP"


def test_resolve_ip_prefers_a_then_falls_back_to_aaaa(router):
    from core import dns

    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        name = params.get("name", "")
        rtype = params.get("type")
        if name == "dual.example":
            data = {"A": ["203.0.113.10"], "AAAA": ["2001:db8::10"]}.get(rtype, [])
        elif name == "v6only.example":
            data = {"AAAA": ["2606:4700:4700::1111"]}.get(rtype, [])
        else:
            data = []
        return FakeResponse(200, json.dumps(
            {"Status": 0, "Answer": [{"data": value} for value in data]}
        ))

    router.add_handler(handler)
    assert dns.first_ip("dual.example") == "203.0.113.10"
    assert dns.resolve_ip("dual.example") == "203.0.113.10"
    assert dns.first_ip("v6only.example") is None
    assert dns.resolve_ip("v6only.example") == "2606:4700:4700::1111"
    assert dns.resolve_ip("none.example") is None


def test_collect_ip_domain_with_only_aaaa_uses_ipv6(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("name") == "v6.example" and params.get("type") == "AAAA":
            return FakeResponse(200, json.dumps(
                {"Status": 0, "Answer": [{"data": "2606:4700:4700::1111"}]}
            ))
        return FakeResponse(200, json.dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    router.add_json(
        "http://ip-api.com/json/2606:4700:4700::1111",
        {"status": "success", "query": "2606:4700:4700::1111", "country": "Netherlands",
         "countryCode": "NL"},
    )
    result = ipgeo.collect_ip("v6.example")
    assert result["ip"] == "2606:4700:4700::1111"
    assert result["version"] == 6
    assert result["country"] == "Netherlands"
    assert result["country_code"] == "NL"
    assert result["error"] is None


def test_website_enrichment_uses_aaaa_when_no_a(router, demo_html, monkeypatch):
    from core import website

    router.add("https://v6web.example", text=demo_html)
    for path in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/static/favicon.png",
                 "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://v6web.example" + path, status=404)

    def doh(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("name") == "v6web.example" and params.get("type") == "AAAA":
            answers = [{"data": "2606:4700:4700::2222"}]
        else:
            answers = []
        return FakeResponse(200, json.dumps({"Status": 0, "Answer": answers}))

    router.add_handler(doh)
    router.add_json(
        "http://ip-api.com/json/2606:4700:4700::2222",
        {"status": "success", "query": "2606:4700:4700::2222", "country": "France",
         "countryCode": "FR"},
    )
    monkeypatch.setattr(
        website.tls, "collect_tls", lambda host, **kwargs: tls.empty(host, "stubbed")
    )
    info = website.collect_website("v6web.example", enrich=True)
    assert info["ip"]["ip"] == "2606:4700:4700::2222"
    assert info["ip"]["version"] == 6
    assert info["ip"]["country"] == "France"
    assert info["ip"]["error"] is None


def test_dossier_fallback_ip_uses_aaaa(router):
    from core import dossier

    router.add_json(
        "http://ip-api.com/json/2606:4700:4700::3333",
        {"status": "success", "query": "2606:4700:4700::3333", "country": "Germany",
         "countryCode": "DE"},
    )
    result = dossier._fallback_ip({"records": {"A": [], "AAAA": ["2606:4700:4700::3333"]}})
    assert result["ip"] == "2606:4700:4700::3333"
    assert result["version"] == 6
    assert result["country"] == "Germany"
    assert result["country_code"] == "DE"
    empty = dossier._fallback_ip({"records": {"A": [], "AAAA": []}})
    assert empty["error"] == "no A record from DNS"
