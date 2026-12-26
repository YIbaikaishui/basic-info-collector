"""纯解析逻辑测试：不发任何请求，只喂 HTML/字符串。"""

from __future__ import annotations

import pytest

from core import contacts, fingerprint, site_assets
from core.website import parse_basic


def test_parse_basic_reads_title_and_meta(demo_html):
    basic = parse_basic("https://demo.example.org", demo_html, 200)
    assert basic["title"] == "示例科技 - 企业官网"
    assert basic["description"] == "示例科技提供云服务与技术支持"
    assert basic["keywords"] == "云服务,技术支持,示例科技"
    assert basic["status_code"] == 200
    assert basic["canonical"] == "https://demo.example.org/"
    assert basic["language"] == "zh-CN"


def test_parse_basic_open_graph(demo_html):
    basic = parse_basic("https://demo.example.org", demo_html, 200)
    assert basic["open_graph"]["title"] == "示例科技"
    assert basic["open_graph"]["description"] == "示例科技提供云服务与技术支持"


def test_parse_basic_missing_fields_are_empty(example_html):
    basic = parse_basic("https://example.com", example_html, 200)
    assert basic["title"] == "Example Domain"
    # 没有 meta description / keywords 时必须是空串而不是 None
    assert basic["description"] == ""
    assert basic["keywords"] == ""
    assert basic["canonical"] is None
    assert basic["language"] == "en"


def test_parse_basic_tolerates_garbage():
    basic = parse_basic("https://x.example", "\x00not html at all", 0)
    assert basic["title"] == ""
    assert basic["status_code"] == 0


# ---- 联系方式 ----------------------------------------------------------------


def test_extract_emails(demo_html):
    emails = contacts.extract_emails(demo_html)
    assert "contact@demo.example.org" in emails
    assert "support@demo.example.org" in emails


def test_email_regex_does_not_swallow_image_suffix(demo_html):
    """``logo@2x.png`` 形似邮箱，必须被过滤掉。"""
    emails = contacts.extract_emails(demo_html)
    assert not any(email.endswith(".png") for email in emails)


def test_extract_social_profiles(demo_html):
    social = contacts.extract_social(demo_html)
    assert social["weibo"] == ["https://weibo.com/u/1234567890"]
    assert social["zhihu"] == ["https://www.zhihu.com/people/demo-org"]
    assert social["github"] == ["https://github.com/demo-org"]
    assert social["bilibili"] == ["https://space.bilibili.com/123456"]
    assert social["juejin"] == ["https://juejin.cn/user/929899421461885"]


def test_github_reserved_paths_are_filtered(demo_html):
    """``github.com/about`` 是平台页，不是账号。"""
    social = contacts.extract_social(demo_html)
    assert "https://github.com/about" not in social["github"]


def test_extract_wechat(demo_html):
    wechat = contacts.extract_wechat(demo_html)
    assert "示例科技" in wechat["public_accounts"]
    assert "demo_tech_2026" in wechat["wechat_ids"]
    assert wechat["qr_hint"] is True


def test_social_summary_collapses_to_first_url(demo_html):
    extracted = contacts.extract_all(demo_html)
    summary = contacts.social_summary(extracted)
    assert summary["github"] == "https://github.com/demo-org"


def test_social_summary_none_when_empty():
    assert contacts.social_summary({"social": {}}) is None


def test_extract_phones_from_fixture(demo_html):
    phones = contacts.extract_phones(demo_html)
    # 固话在 fixture 里是明文；手机号是占位值，不做断言
    assert "01088886666" in phones


def test_dedupe_respects_limit():
    assert contacts._dedupe(["a", "a", "b", "c"], 2) == ["a", "b"]


# ---- ICP 备案号 --------------------------------------------------------------


def test_extract_icp(demo_html):
    icp = site_assets.extract_icp(demo_html)
    assert icp == {"number": "京ICP备12345678号-1", "kind": "icp"}


@pytest.mark.parametrize(
    "text, expected_kind, expected_number",
    [
        ("京ICP备12345678号", "icp", "京ICP备12345678号"),
        ("粤ICP备1234567号-2", "icp", "粤ICP备1234567号-2"),
        ("京公网安备11000002000001号", "police", "京公网安备11000002000001号"),
        ("ICP证12345678号", "license", "ICP证12345678号"),
        # 其他省份简称 + 边界位数
        ("新ICP备2024000001号", "icp", "新ICP备2024000001号"),
        ("藏ICP备12345678号-10", "icp", "藏ICP备12345678号-10"),
        ("沪公网安备12345678号", "police", "沪公网安备12345678号"),
        ("粤公网安备44010602000001号", "police", "粤公网安备44010602000001号"),
        ("浙ICP证123456789012号", "license", "浙ICP证123456789012号"),
    ],
)
def test_extract_icp_kinds(text, expected_kind, expected_number):
    result = site_assets.extract_icp(f"<p>备案号：{text}。</p>")
    assert result == {"number": expected_number, "kind": expected_kind}


def test_all_31_province_abbreviations_supported():
    provinces = "京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼川贵云藏陕甘青宁新渝"
    assert len(provinces) == 31
    for province in provinces:
        result = site_assets.extract_icp(f"<p>{province}ICP备12345678号</p>")
        assert result == {"number": f"{province}ICP备12345678号", "kind": "icp"}


def test_police_filing_requires_hao_suffix():
    # 「号」必选，且后面不能紧跟数字
    assert site_assets.extract_icp("<p>京公网安备11000002000001</p>") is None
    assert site_assets.extract_icp("<p>京公网安备" + "1" * 19 + "号</p>") is None
    assert site_assets.extract_icp("<p>京ICP备" + "1" * 11 + "号</p>") is None
    assert site_assets.extract_icp("<p>京ICP证" + "1" * 13 + "号</p>") is None


def test_icp_license_not_truncated():
    result = site_assets.extract_icp("<p>京ICP证B2A1B2C3D4E5号</p>")
    assert result == {"number": "京ICP证B2A1B2C3D4E5号", "kind": "license"}


def test_extract_icp_picks_earliest_match_in_text():
    both = "<p>京ICP备12345678号 京公网安备11000002000001号</p>"
    assert site_assets.extract_icp(both) == {
        "number": "京ICP备12345678号",
        "kind": "icp",
    }
    reversed_order = "<p>京公网安备11000002000001号 京ICP备12345678号</p>"
    assert site_assets.extract_icp(reversed_order) == {
        "number": "京公网安备11000002000001号",
        "kind": "police",
    }


def test_extract_icp_absent_returns_none(example_html):
    assert site_assets.extract_icp(example_html) is None


def test_extract_icp_empty_input():
    assert site_assets.extract_icp("") is None


# ---- 指纹 --------------------------------------------------------------------


def test_fingerprint_from_headers():
    findings = fingerprint.detect_from_headers(
        {"Server": "nginx/1.25", "X-Powered-By": "PHP/8.2"}
    )
    names = {item["name"] for item in findings}
    assert names == {"Nginx", "PHP"}


def test_fingerprint_cloudflare_from_cf_ray():
    result = fingerprint.detect({"CF-RAY": "abc123-LAX"}, "")
    assert result["cdn"] == "Cloudflare"
    assert any(item["name"] == "Cloudflare" for item in result["technologies"])


def test_fingerprint_nextjs_from_html(demo_html):
    result = fingerprint.detect({}, demo_html)
    assert "Next.js" in result["by_category"].get("framework", [])


def test_fingerprint_evidence_is_recorded():
    result = fingerprint.detect({"Server": "cloudflare"}, "")
    cloudflare = next(i for i in result["technologies"] if i["name"] == "Cloudflare")
    assert any("server: cloudflare" in e for e in cloudflare["evidence"])


def test_fingerprint_empty_input_yields_nothing():
    result = fingerprint.detect({}, "")
    assert result["technologies"] == []
    assert result["cdn"] is None
    assert result["cms"] is None


def test_is_behind_cdn():
    assert fingerprint.is_behind_cdn({"cf-ray": "x"}) is True
    assert fingerprint.is_behind_cdn({"Server": "nginx"}) is False


# ---- B1-10 技术指纹精硬 ------------------------------------------------------


def _tech(result, name):
    return next((item for item in result["technologies"] if item["name"] == name), None)


def test_fingerprint_no_longer_flags_generic_app_or_static_js():
    result = fingerprint.detect({}, '<div id="app"></div><script src="/_app/main.js"></script>')
    assert result["technologies"] == []
    assert result["framework"] is None

    static_result = fingerprint.detect({}, '<script src="/static/js/app.js"></script>')
    assert static_result["technologies"] == []


def test_fingerprint_react_requires_script_context():
    plain = fingerprint.detect({}, "please load react.js from the docs")
    assert _tech(plain, "React") is None

    minified = fingerprint.detect({}, '<script src="https://cdn.example/react.min.js"></script>')
    react = _tech(minified, "React")
    assert react is not None
    assert react["confidence"] == "medium"
    assert any("script src react*.js" in evidence for evidence in react["evidence"])

    versioned = fingerprint.detect({}, "<script src='/assets/react.js?v=18'></script>")
    assert _tech(versioned, "React") is not None

    marker = fingerprint.detect({}, '<div data-reactroot=""></div>')
    assert _tech(marker, "React")["confidence"] == "high"


def test_fingerprint_vue_script_and_scoped_marker():
    script = fingerprint.detect({}, '<script src="/js/vue.min.js"></script>')
    vue = _tech(script, "Vue")
    assert vue is not None
    assert vue["confidence"] == "medium"

    scoped = fingerprint.detect({}, '<div data-v-7a7a37b1></div>')
    vue_scoped = _tech(scoped, "Vue")
    assert vue_scoped is not None
    assert vue_scoped["confidence"] == "high"
    assert any("data-v" in evidence for evidence in vue_scoped["evidence"])


def test_fingerprint_confidence_upgrades_with_stronger_evidence():
    result = fingerprint.detect(
        {},
        '<script src="/js/react.min.js"></script><div data-reactroot></div>',
    )
    react = _tech(result, "React")
    assert react["confidence"] == "high"
    assert len(react["evidence"]) == 2


def test_fingerprint_every_technology_has_valid_confidence():
    result = fingerprint.detect(
        {
            "Server": "nginx",
            "X-Powered-By": "PHP/8.2",
            "X-Vercel-Id": "abc",
            "CF-RAY": "xyz-LAX",
        },
        '<meta name="generator" content="WordPress 6.4"><div data-v-12345678></div>',
    )
    assert result["technologies"]
    for item in result["technologies"]:
        assert item["confidence"] in {"high", "medium", "low"}
        assert item["evidence"]
    assert _tech(result, "Vercel")["category"] == "hosting"
    assert _tech(result, "Vercel")["confidence"] == "high"
    assert _tech(result, "WordPress")["confidence"] == "high"
    assert _tech(result, "Cloudflare")["confidence"] == "high"


def test_fingerprint_expanded_high_signal_rules():
    fly = fingerprint.detect({"Fly-Request-Id": "id", "Server": "Caddy"}, "")
    assert _tech(fly, "Fly.io")["category"] == "hosting"
    assert _tech(fly, "Caddy")["category"] == "web-server"

    drupal = fingerprint.detect({"X-Drupal-Cache": "HIT"}, "")
    assert _tech(drupal, "Drupal")["category"] == "cms"
    assert drupal["cms"] == "Drupal"

    nextjs = fingerprint.detect({"X-Powered-By": "Next.js"}, "")
    assert nextjs["framework"] == "Next.js"

    webflow = fingerprint.detect({}, "<html data-wf-site='abc'></html>")
    assert _tech(webflow, "Webflow")["category"] == "cms"

    angular = fingerprint.detect({}, '<app-root ng-version="17.0.0"></app-root>')
    assert _tech(angular, "Angular")["confidence"] == "high"


# ---- B1-11 联系方式 / 电话精硬 ------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ("电话：+86 138-0013-8000", ["13800138000"]),
        ("电话：8613800138000", ["13800138000"]),
        ("电话：+86-138-0013-8000", ["13800138000"]),
        ("电话：138 0013 8000", ["13800138000"]),
        ("电话：13800138000", ["13800138000"]),
        ("订单号 202413800138000123", []),
        ("编号 9138001380000", []),
        ("长单号 138001380001234", []),
    ],
)
def test_mobile_extraction_respects_digit_boundaries_and_normalizes(text, expected):
    assert contacts.extract_phones(text) == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("座机：010-88886666", ["01088886666"]),
        ("座机：0755-1234567", ["07551234567"]),
        ("座机：0755 1234 5678", ["075512345678"]),
        ("座机：0571-8888888", ["05718888888"]),
        ("座机：021 8888 6666", ["02188886666"]),
        ("编号 010888866661", []),
        ("编号 0755123456789012", []),
    ],
)
def test_landline_extraction_supports_three_and_four_digit_area_codes(text, expected):
    assert contacts.extract_phones(text) == expected


def test_extract_phones_mobiles_before_landlines_and_deduped():
    text = "010-88886666 和 0755-1234567 以及 +86 138-0013-8000 和 13800138000"
    assert contacts.extract_phones(text) == [
        "13800138000",
        "01088886666",
        "07551234567",
    ]


def test_extract_emails_mailto_entities_and_dedupe():
    html = (
        '<a href="mailto:Sales@Example.com?subject=Hi">mail</a>'
        '<a href="mailto:ops%40example.org,dev%40example.org">team</a>'
        "<p>sales&#64;example.com &amp; Sales@Example.com</p>"
        "<img src='logo@2x.png'>"
        '<a href="mailto:logo@2x.png">bad</a>'
    )
    emails = contacts.extract_emails(html)
    assert emails == ["sales@example.com", "ops@example.org", "dev@example.org"]
    assert all(not email.endswith(".png") for email in emails)


def test_github_reserved_includes_orgs_packages_codespaces():
    html = (
        '<a href="https://github.com/orgs">orgs</a>'
        '<a href="https://github.com/packages">packages</a>'
        '<a href="https://github.com/codespaces">codespaces</a>'
        '<a href="https://github.com/demo-org">real</a>'
    )
    social = contacts.extract_social(html)
    assert social["github"] == ["https://github.com/demo-org"]
    for word in ("orgs", "packages", "codespaces"):
        assert word in contacts.GITHUB_RESERVED


def test_phone_module_reuses_contacts_extraction():
    from core import phone

    text = "手机 +86 138-0013-8000，座机 0755-1234567，长单号 202413800138000123"
    assert phone.extract_phones_from_text(text) == contacts.extract_phones(text)
    assert phone.extract_phones_from_text(text) == ["13800138000", "07551234567"]
    assert phone.extract_phones_from_text("") == []


@pytest.mark.parametrize(
    "raw, expected_type, expected_phone, expected_valid",
    [
        ("13800138000", "mobile", "13800138000", True),
        ("+86 138-0013-8000", "mobile", "13800138000", True),
        ("8613800138000", "mobile", "13800138000", True),
        ("010-88886666", "landline", "01088886666", True),
        ("0755-1234567", "landline", "07551234567", True),
        ("0755 1234 5678", "landline", "075512345678", True),
        ("12345", "unknown", "12345", False),
        ("1380013800", "unknown", "1380013800", False),
        ("0532-123", "unknown", "0532-123", False),
    ],
)
def test_validate_phone(raw, expected_type, expected_phone, expected_valid):
    from core import phone

    result = phone.validate_phone(raw)
    assert result["type"] == expected_type
    assert result["valid"] is expected_valid
    if expected_valid:
        assert result["phone"] == expected_phone
