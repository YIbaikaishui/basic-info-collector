"""URL / 主机名解析的边界测试（纯字符串，不发请求）。"""

from __future__ import annotations

import pytest

from core.utils import base_url, domain_from_url, normalize_domain, normalize_url


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://example.com/a/b?x=1#frag", "example.com"),
        ("http://example.com", "example.com"),
        ("HTTPS://Example.COM/Path?Q=1", "example.com"),
        ("https://example.com:8443/path", "example.com"),
        ("https://user:pass@example.com:8443/path?q=1", "example.com"),
        ("https://user@Example.com/", "example.com"),
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("example.com:8080/path", "example.com"),
        ("example.com?x=1", "example.com"),
        ("example.com#frag", "example.com"),
        ("//user@Example.com/x", "example.com"),
        ("https://[2001:db8::1]:8443/path", "2001:db8::1"),
        ("https://[2001:DB8::1]/", "2001:db8::1"),
        ("[2001:db8::1]:8443", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:DB8::1", "2001:db8::1"),
        ("", ""),
        ("   ", ""),
    ],
)
def test_domain_from_url(raw, expected):
    assert domain_from_url(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://example.com/a/b?x=1", "example.com"),
        ("HTTPS://Example.COM:8443/a?b=1", "example.com"),
        ("https://user:pw@example.com:8443/", "example.com"),
        ("example.com/", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://[2001:db8::1]:8443/x", "2001:db8::1"),
        ("[2001:DB8::1]:8443", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("", ""),
    ],
)
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "https://example.com"),
        ("example.com/a", "https://example.com/a"),
        ("https://example.com", "https://example.com"),
        ("http://example.com/x", "http://example.com/x"),
        # 大写协议不能被二次拼前缀
        ("HTTPS://example.com", "https://example.com"),
        ("HTTP://example.com/x", "http://example.com/x"),
        ("Https://Example.com/Path", "https://Example.com/Path"),
        ("//example.com/x", "https://example.com/x"),
        ("", ""),
        ("   ", ""),
    ],
)
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


def test_normalize_url_uppercase_scheme_not_double_prefixed():
    for raw in ("HTTPS://example.com", "https://example.com", "HTTP://example.com"):
        normalized = normalize_url(raw)
        assert normalized.count("://") == 1
        assert normalized.lower().startswith(("http://", "https://"))


def test_base_url_handles_uppercase_scheme_and_ipv6():
    assert base_url("HTTPS://Example.com/a/b") == "https://Example.com"
    assert base_url("https://[2001:db8::1]:8443/a") == "https://[2001:db8::1]:8443"


def test_unused_crt_sh_rate_limit_config_removed():
    from core import utils

    assert "crt.sh" not in utils.rate_limiter._intervals
