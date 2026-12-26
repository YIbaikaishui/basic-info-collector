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
    "text, expected_kind",
    [
        ("京ICP备12345678号", "icp"),
        ("粤ICP备1234567号-2", "icp"),
        ("京公网安备11000002000001号", "police"),
        ("ICP证12345678号", "license"),
    ],
)
def test_extract_icp_kinds(text, expected_kind):
    result = site_assets.extract_icp(f"<p>{text}</p>")
    assert result is not None
    assert result["kind"] == expected_kind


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
