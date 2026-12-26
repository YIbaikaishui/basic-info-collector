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
        "present": False,
        "record": None,
        "policy": None,
        "pct": None,
        "report_uri": None,
        "ruf": None,
        "fo": None,
        "adkim": None,
        "aspf": None,
        "sp": None,
        "issues": [],
        "checked": False,
        "error": None,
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


# ---- B1-8 精硬：DoH 端点回退 / DMARC 结构化 / SPF 深解析 / CAA / mail_security ----


import json as _json


def test_query_falls_back_on_servfail_status(router):
    """主端点 HTTP 200 但 DNS status=SERVFAIL 时要换下一个端点。"""
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if "cloudflare-dns" in url:
            return FakeResponse(200, _json.dumps({"Status": 2, "Comment": "SERVFAIL"}))
        answers = [{"data": "9.9.9.9"}] if params.get("type") == "A" else []
        return FakeResponse(200, _json.dumps({"Status": 0, "Answer": answers}))

    router.add_handler(handler)
    result = dns.collect_dns("d.example")
    assert result["records"]["A"] == ["9.9.9.9"]
    assert result["records_source"] == "https://dns.google/resolve"


def test_query_error_details_include_endpoint_and_dns_status(router):
    """全部端点 SERVFAIL/REFUSED 时错误带端点与 DNS status，不出现误导的 HTTP 200。"""
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        return FakeResponse(200, _json.dumps({"Status": 5, "Comment": "REFUSED"}))

    router.add_handler(handler)
    result = dns.collect_dns("refused.example")
    assert result["records"]["A"] == []
    joined = " | ".join(result["errors"])
    assert "DNS status 5" in joined
    assert "https://cloudflare-dns.com/dns-query" in joined
    assert "https://dns.google/resolve" in joined
    assert "HTTP 200" not in joined
    assert result["mail_security"]["grade"] == "unknown"
    assert result["mail_security"]["unknowns"]


def test_query_non_json_200_is_reported_as_non_json(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        return FakeResponse(200, "<html>not dns json</html>", {"Content-Type": "text/html"})

    router.add_handler(handler)
    query = dns._query("x.example", "A")
    assert query["ok"] is False
    assert query["status"] is None
    assert "non-JSON" in query["error"]
    assert "https://cloudflare-dns.com/dns-query" in query["error"]


def test_dmarc_query_failure_is_not_silent_absent(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("name", "").startswith("_dmarc."):
            return FakeResponse(200, _json.dumps({"Status": 2, "Comment": "SERVFAIL"}))
        return FakeResponse(200, _json.dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert result["dmarc"]["present"] is False
    assert result["dmarc"]["checked"] is False
    assert result["dmarc"]["error"]
    assert "DNS status 2" in result["dmarc"]["error"]
    assert any(e.startswith("DMARC:") for e in result["errors"])


def test_dmarc_nxdomain_is_checked_absent(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("name", "").startswith("_dmarc."):
            return FakeResponse(200, _json.dumps({"Status": 3}))
        answers = [{"data": "1.2.3.4"}] if params.get("type") == "A" else []
        return FakeResponse(200, _json.dumps({"Status": 0, "Answer": answers}))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert result["dmarc"]["checked"] is True
    assert result["dmarc"]["present"] is False
    assert result["dmarc"]["error"] is None
    assert not any(e.startswith("DMARC:") for e in result["errors"])


def test_dmarc_deep_parse_fields():
    parsed = dns._parse_dmarc_records([
        '"v=DMARC1; p=quarantine; pct=50; rua=mailto:a@x.example; ruf=mailto:f@x.example; '
        'fo=1; adkim=s; aspf=r; sp=reject"'
    ])
    assert parsed["present"] is True
    assert parsed["policy"] == "quarantine"
    assert parsed["pct"] == 50
    assert parsed["report_uri"] == "mailto:a@x.example"
    assert parsed["ruf"] == "mailto:f@x.example"
    assert parsed["fo"] == "1"
    assert parsed["adkim"] == "s"
    assert parsed["aspf"] == "r"
    assert parsed["sp"] == "reject"
    assert parsed["issues"] == []
    assert parsed["checked"] is True
    assert parsed["error"] is None


def test_dmarc_deep_parse_issues():
    parsed = dns._parse_dmarc_records([
        '"v=DMARC1; p=bogus; pct=abc; adkim=x; aspf=z; sp=weird"',
        '"v=DMARC1; p=none"',
    ])
    assert parsed["present"] is True
    assert parsed["policy"] == "bogus"
    assert parsed["pct"] is None
    issues = parsed["issues"]
    assert "invalid p value: bogus" in issues
    assert "invalid pct value: abc" in issues
    assert "invalid adkim value: x" in issues
    assert "invalid aspf value: z" in issues
    assert "invalid sp value: weird" in issues
    assert "no rua tag (aggregate reports not requested)" in issues
    assert "multiple DMARC records found" in issues


def test_dmarc_pct_out_of_range_and_missing_p():
    parsed = dns._parse_dmarc_records(['"v=DMARC1; pct=150; rua=mailto:a@x.example"'])
    assert parsed["policy"] is None
    assert parsed["pct"] == 150
    assert "missing p tag" in parsed["issues"]
    assert "pct out of range" in parsed["issues"]


def test_analyze_spf_deep_fields():
    result = dns.analyze_spf(["v=spf1 include:a.example ~all"])
    assert result["present"] is True
    assert result["records"] == ["v=spf1 include:a.example ~all"]
    assert result["valid"] is True
    assert result["issues"] == []
    assert result["lookup_count"] == 1
    assert result["redirect"] is None

    absent = dns.analyze_spf(["not-spf"])
    assert absent["present"] is False
    assert absent["records"] == []
    assert absent["valid"] is False
    assert absent["issues"] == []
    assert absent["lookup_count"] == 0
    assert absent["redirect"] is None


def test_analyze_spf_detects_multiple_records():
    result = dns.analyze_spf(["v=spf1 -all", "v=spf1 include:b.example ~all"])
    assert result["record"] == "v=spf1 -all"
    assert result["records"] == ["v=spf1 -all", "v=spf1 include:b.example ~all"]
    assert result["valid"] is False
    assert "multiple SPF records found" in result["issues"]


def test_analyze_spf_missing_all_and_permissive_and_neutral():
    missing = dns.analyze_spf(["v=spf1 include:a.example"])
    assert missing["policy"] is None
    assert missing["valid"] is False
    assert "missing all mechanism" in missing["issues"]

    plus = dns.analyze_spf(["v=spf1 +all"])
    assert plus["policy"] == "+all"
    assert plus["valid"] is True
    assert any("+all" in issue for issue in plus["issues"])

    neutral = dns.analyze_spf(["v=spf1 ?all"])
    assert neutral["policy"] == "?all"
    assert neutral["valid"] is True
    assert any("?all" in issue for issue in neutral["issues"])

    bare = dns.analyze_spf(["v=spf1 all"])
    assert bare["policy"] == "+all"


def test_analyze_spf_lookup_count_and_redirect():
    record = (
        "v=spf1 a mx include:_spf.x.example ptr exists:%{i}.x.example "
        "ip4:192.0.2.0/24 ip6:2001:db8::/32 ~all"
    )
    result = dns.analyze_spf([record])
    assert result["lookup_count"] == 5
    assert result["valid"] is True

    redirect = dns.analyze_spf(["v=spf1 redirect=_spf.example"])
    assert redirect["redirect"] == "_spf.example"
    assert redirect["lookup_count"] == 1
    assert redirect["valid"] is False
    assert "missing all mechanism" in redirect["issues"]


def test_analyze_spf_lookup_limit_exceeded():
    includes = " ".join(f"include:s{i}.example" for i in range(11))
    result = dns.analyze_spf([f"v=spf1 {includes} -all"])
    assert result["lookup_count"] == 11
    assert result["valid"] is False
    assert "lookup count 11 exceeds 10" in result["issues"]


def test_collect_dns_parses_caa(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("type") == "CAA":
            data = [
                '0 issue "letsencrypt.org"',
                '0 issuewild ";"',
                '128 iodef "mailto:sec@x.example"',
            ]
            return FakeResponse(200, _json.dumps(
                {"Status": 0, "Answer": [{"data": value} for value in data]}
            ))
        return FakeResponse(200, _json.dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert "CAA" in result["records"]
    assert result["record_counts"]["CAA"] == 3
    assert result["caa"] == [
        {"flags": 0, "tag": "issue", "value": "letsencrypt.org"},
        {"flags": 0, "tag": "issuewild", "value": ";"},
        {"flags": 128, "tag": "iodef", "value": "mailto:sec@x.example"},
    ]


def test_mail_security_strong_moderate_weak_unknown():
    spf_strict = dns.analyze_spf(["v=spf1 -all"])
    dmarc_reject = dns._parse_dmarc_records(['"v=DMARC1; p=reject; rua=mailto:a@x.example"'])
    dmarc_absent = dns._parse_dmarc_records([])
    mx = dns._mx_summary(["10 mx1.google.com"])

    strong = dns._build_mail_security(spf_strict, dmarc_reject, mx, True, True)
    assert strong["grade"] == "strong"
    assert strong["confidence"] == "high"
    assert "SPF" in strong["scope"] and "DMARC" in strong["scope"] and "MX" in strong["scope"]
    assert strong["signals"] == ["spf:-all", "dmarc:reject", "mx:present"]
    assert strong["unknowns"] == []

    moderate = dns._build_mail_security(spf_strict, dmarc_absent, mx, True, True)
    assert moderate["grade"] == "moderate"
    assert "dmarc:absent" in moderate["signals"]

    plus_all = dns.analyze_spf(["v=spf1 +all"])
    weak = dns._build_mail_security(plus_all, dmarc_reject, mx, True, True)
    assert weak["grade"] == "weak"
    assert "spf:+all" in weak["signals"]

    spf_absent = dns.analyze_spf([])
    weak_missing = dns._build_mail_security(spf_absent, dmarc_absent, [], True, True)
    assert weak_missing["grade"] == "weak"
    assert "spf:absent" in weak_missing["signals"]
    assert "dmarc:absent" in weak_missing["signals"]
    assert "mx:absent" in weak_missing["signals"]

    unknown = dns._build_mail_security(spf_absent, dns.analyze_dmarc_empty(), [], False, False)
    assert unknown["grade"] == "unknown"
    assert unknown["confidence"] == "low"
    assert len(unknown["unknowns"]) == 3


def test_mail_security_downgrades_confidence_on_partial_unknowns():
    spf_strict = dns.analyze_spf(["v=spf1 -all"])
    mx = dns._mx_summary(["10 mx1.google.com"])
    dmarc_failed = dns.analyze_dmarc_empty(checked=False, error="DNS status 2")
    result = dns._build_mail_security(spf_strict, dmarc_failed, mx, True, True)
    assert result["grade"] == "moderate"
    assert result["confidence"] == "medium"
    assert any(item.startswith("dmarc:") for item in result["unknowns"])


def test_mail_security_null_mx(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("type") == "MX":
            return FakeResponse(200, _json.dumps(
                {"Status": 0, "Answer": [{"data": "0 ."}]}
            ))
        return FakeResponse(200, _json.dumps({"Status": 0, "Answer": []}))

    router.add_handler(handler)
    result = dns.collect_dns("nomail.example")
    assert result["mx"][0]["null_mx"] is True
    assert "mx:null" in result["mail_security"]["signals"]


def test_mx_provider_matching_respects_domain_suffix_boundary():
    parsed = dns._mx_summary([
        "10 mx.163.com.evil.example",
        "20 mx.163.com",
        "30 aspmx.l.google.com",
        "0 .",
    ])
    assert parsed[0]["provider"] == ""
    assert parsed[0]["null_mx"] is False
    assert parsed[1]["provider"] == "网易"
    assert parsed[2]["provider"] == "Google Workspace"
    assert parsed[3]["host"] == "."
    assert parsed[3]["null_mx"] is True
    assert parsed[3]["provider"] == ""


@pytest.mark.parametrize(
    "raw, expected",
    [
        ('"v=spf1 -all"', "v=spf1 -all"),
        ('"part1" "part2"', "part1part2"),
        (r'"a\"b"', 'a"b'),
        (r'"back\\slash"', "back\\slash"),
        (r'"\065BC"', "ABC"),
        ("unquoted-value", "unquoted-value"),
        ('"v=DKIM1; k=rsa; p=AA" "BB"', "v=DKIM1; k=rsa; p=AABB"),
    ],
)
def test_clean_txt_handles_quoted_segments_and_escapes(raw, expected):
    assert dns._clean_txt(raw) == expected


def test_dkim_default_selectors_and_errors(router):
    assert dns.DEFAULT_DKIM_SELECTORS == (
        "default", "google", "s1", "s2", "selector1", "selector2", "k1",
    )

    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        name = params.get("name", "")
        if name.startswith("selector1._domainkey."):
            return FakeResponse(200, _json.dumps({
                "Status": 0,
                "Answer": [{"data": '"v=DKIM1; k=rsa; p=AAA"'}],
            }))
        if name.startswith("k1._domainkey."):
            return FakeResponse(200, _json.dumps({"Status": 2, "Comment": "SERVFAIL"}))
        return FakeResponse(200, _json.dumps({"Status": 3}))

    router.add_handler(handler)
    detail = dns.probe_dkim_with_errors("x.example")
    assert detail["selectors"] == ["selector1"]
    assert any(item.startswith("k1:") for item in detail["errors"])

    result = dns.collect_dns("x.example", with_dkim=True)
    assert result["dkim_selectors"] == ["selector1"]
    assert result["dkim_errors"]
    assert any("DNS status 2" in item for item in result["dkim_errors"])


def test_nxdomain_flag_true_only_when_all_queries_nxdomain(router):
    router.add_handler(doh_answers([], status=3))
    result = dns.collect_dns("gone.example")
    assert result["nxdomain"] is True
    assert result["errors"] == []


def test_nxdomain_flag_false_when_domain_exists(router):
    def handler(url, params):
        if "dns-query" not in url and "resolve" not in url:
            return None
        if params.get("type") == "A":
            return FakeResponse(200, _json.dumps(
                {"Status": 0, "Answer": [{"data": "1.2.3.4"}]}
            ))
        return FakeResponse(200, _json.dumps({"Status": 3}))

    router.add_handler(handler)
    result = dns.collect_dns("x.example")
    assert result["nxdomain"] is False


def test_empty_dns_has_full_new_skeleton():
    result = dns.empty_dns("x.example", "enrich disabled")
    for key in ("caa", "dkim_errors", "nxdomain", "mail_security"):
        assert key in result
    assert result["caa"] == []
    assert result["dkim_errors"] == []
    assert result["nxdomain"] is False
    assert result["mail_security"]["grade"] == "unknown"
    assert result["mail_security"]["unknowns"] == ["enrich disabled"]
    assert result["spf"]["records"] == []
    assert result["dmarc"]["checked"] is False
