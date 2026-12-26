"""DNS 采集与邮件安全线索解析。

全部走 conftest 的 Router，不发真实请求。
"""

from __future__ import annotations

import pytest

from core import dns

from conftest import FakeResponse


def doh_answers(answers, status=0):
    """构造一个只回应 DoH 查询的 handler。"""
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        return FakeResponse(
            200,
            __import__("json").dumps({"Status": status, "Answer": answers}),
            {"Content-Type": "application/json"},
        )

    return handler


def test_collect_dns_parses_all_record_types(router):
    # 一次 handler 覆盖 6 种记录类型，按 qtype 分流
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        by_type = {
            "A": ["1.2.3.4"],
            "AAAA": ["2001:db8::1"],
            "MX": ["10 mail.demo.example"],
            "TXT": ['"v=spf1 include:mailgun.org -all"'],
            "NS": ["ns1.demo.example"],
            "CNAME": [],
        }
        data = by_type.get(params.get("type"), [])
        return FakeResponse(
            200,
            __import__("json").dumps(
                {"Status": 0, "Answer": [{"data": value} for value in data]}
            ),
        )

    router.add_handler(handler)
    result = dns.collect_dns("demo.example")
    assert result["records"]["A"] == ["1.2.3.4"]
    assert result["records"]["AAAA"] == ["2001:db8::1"]
    assert result["records"]["MX"] == ["10 mail.demo.example"]
    assert result["records"]["NS"] == ["ns1.demo.example"]
    # TXT 必须去掉 DoH 带的引号
    assert result["records"]["TXT"] == ["v=spf1 include:mailgun.org -all"]


def test_collect_dns_survives_total_failure(router):
    """路由表里没有任何 DoH 端点 -> 请求全失败，仍要返回完整骨架而不抛异常。"""
    result = dns.collect_dns("no-such.example")
    assert result["domain"] == "no-such.example"
    assert set(result["records"]) == set(dns.RECORD_TYPES)
    assert all(count == 0 for count in result["record_counts"].values())
    assert result["spf"]["present"] is False
    assert result["dmarc"]["present"] is False
    assert result["errors"]  # 失败原因要如实记下来


def test_collect_dns_empty_domain_degrades():
    result = dns.collect_dns("")
    assert result["domain"] == ""
    assert "empty domain" in result["errors"]


def test_collect_dns_falls_back_to_second_resolver(router):
    """第一个 DoH 端点返回非 JSON，第二个要能顶上。"""
    def handler(url, params):
        if "cloudflare-dns" in url:
            return FakeResponse(502, "bad gateway", {"Content-Type": "text/html"})
        if "dns.google" in url:
            return FakeResponse(200, __import__("json").dumps(
                {"Status": 0, "Answer": [{"data": "9.9.9.9"}]}
            ))
        return None

    router.add_handler(handler)
    result = dns.collect_dns("d.example")
    assert result["records"]["A"] == ["9.9.9.9"]
    assert result["records_source"] == "https://dns.google/resolve"


def test_nxdomain_is_not_treated_as_error(router):
    """Status=3 是"查无此记录"，不该进 errors 列表。"""
    router.add_handler(doh_answers([], status=3))
    result = dns.collect_dns("empty.example")
    assert result["errors"] == []


# ---- SPF --------------------------------------------------------------------


@pytest.mark.parametrize(
    "record, policy",
    [
        ("v=spf1 -all", "-all"),
        ("v=spf1 ~all", "~all"),
        ("v=spf1 +all", "+all"),
        ("v=spf1 ?all", "?all"),
    ],
)
def test_analyze_spf_policy(record, policy):
    result = dns.analyze_spf([record])
    assert result["present"] is True
    assert result["policy"] == policy
    assert result["record"] == record


def test_analyze_spf_counts_includes():
    result = dns.analyze_spf(["v=spf1 include:a.example include:b.example ~all"])
    assert result["include_count"] == 2
    assert result["includes"] == ["a.example", "b.example"]


def test_analyze_spf_absent():
    result = dns.analyze_spf(["_k2n1y4vw3q", "google-site-verification=x"])
    assert result["present"] is False
    assert result["policy"] is None


def test_analyze_spf_ignores_non_spf_txt_first():
    result = dns.analyze_spf(["some-other-txt", "v=spf1 -all"])
    assert result["record"] == "v=spf1 -all"


# ---- DMARC ------------------------------------------------------------------


def test_dmarc_parsed_in_collect(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("name", "").startswith("_dmarc."):
            return FakeResponse(200, __import__("json").dumps({
                "Status": 0,
                "Answer": [{"data": '"v=DMARC1;p=reject;pct=100;rua=mailto:dmarc@x.example"'}],
            }))
        return FakeResponse(200, __import__("json").dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert result["dmarc"]["present"] is True
    assert result["dmarc"]["policy"] == "reject"
    assert result["dmarc"]["pct"] == 100
    assert result["dmarc"]["report_uri"] == "mailto:dmarc@x.example"


def test_dmarc_empty_structure():
    assert dns.analyze_dmarc_empty() == {
        "present": False, "record": None, "policy": None,
        "pct": None, "report_uri": None,
    }


# ---- MX / NS 解读 ------------------------------------------------------------


def test_mx_summary_identifies_provider():
    parsed = dns._mx_summary(["10 mx1.google.com", "20 mx2.google.com"])
    assert all(item["provider"] == "Google Workspace" for item in parsed)
    assert parsed[0]["priority"] == "10"


def test_mx_null_record_has_no_provider():
    """``0 .`` 是 RFC 7505 的空 MX，表示该域不接收邮件。"""
    parsed = dns._mx_summary(["0 ."])
    assert parsed[0]["host"] == "."
    assert parsed[0]["provider"] == ""


def test_ns_provider_detection(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        data = ["hera.ns.cloudflare.com."] if params.get("type") == "NS" else []
        return FakeResponse(200, __import__("json").dumps(
            {"Status": 0, "Answer": [{"data": value} for value in data]}
        ))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert result["ns_provider"] == "Cloudflare"


def test_dkim_probe_only_reports_hits(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        name = params.get("name", "")
        if name.startswith("google._domainkey."):
            return FakeResponse(200, __import__("json").dumps({
                "Status": 0,
                "Answer": [{"data": '"v=DKIM1; k=rsa; p=AAA"'}],
            }))
        return FakeResponse(200, __import__("json").dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    assert dns.probe_dkim("x.example") == ["google"]
