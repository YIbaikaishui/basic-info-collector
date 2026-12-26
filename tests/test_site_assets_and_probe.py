"""站点静态资源（robots / sitemap / favicon）与账号存在性探测。"""

from __future__ import annotations

import json

import pytest

from conftest import FakeResponse
from core import probe, site_assets, website


# ---- robots.txt --------------------------------------------------------------


def test_get_robots_parses_sitemap_and_disallow(router):
    router.add(
        "https://x.example/robots.txt",
        text="User-agent: *\nDisallow: /admin\nSitemap: https://x.example/sitemap.xml\n",
        headers={"Content-Type": "text/plain"},
    )
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is True
    assert result["status"] == 200
    assert result["sitemap_urls"] == ["https://x.example/sitemap.xml"]
    # Disallow: /admin 不等于全站禁止
    assert result["disallow_all"] is False


def test_get_robots_detects_disallow_all(router):
    router.add("https://x.example/robots.txt", text="User-agent: *\nDisallow: /\n")
    result = site_assets.get_robots("https://x.example")
    assert result["disallow_all"] is True


def test_get_robots_missing(router):
    router.add("https://x.example/robots.txt", status=404)
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is False
    assert result["state"] == "absent"
    assert result["status"] == 404
    assert result["content_preview"] == ""
    assert result["error"] is None


@pytest.mark.parametrize(
    "status, expected_exists, expected_state",
    [
        (200, True, "found"),
        (404, False, "absent"),
        (410, False, "absent"),
        (401, None, "unknown"),
        (403, None, "unknown"),
        (429, None, "unknown"),
        (500, None, "unknown"),
        (503, None, "unknown"),
    ],
)
def test_get_robots_tristate(router, status, expected_exists, expected_state):
    text = "User-agent: *\nAllow: /\n" if status == 200 else ""
    router.add("https://x.example/robots.txt", status=status, text=text)
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is expected_exists
    assert result["state"] == expected_state
    if expected_state == "unknown":
        assert result["error"]
    else:
        assert result["error"] is None


def test_get_robots_connection_failure_is_unknown(router):
    # 路由表没有 robots.txt：连接失败，绝不能判成"不存在"
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert result["error"]


def test_get_robots_timeout_is_unknown(router):
    import requests

    def handler(url, params):
        if url.endswith("/robots.txt"):
            raise requests.Timeout("read timed out")
        return None

    router.add_handler(handler)
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert "timed out" in result["error"].lower()


def test_disallow_all_ignores_specific_bot_group(router):
    router.add(
        "https://x.example/robots.txt",
        text="User-agent: BadBot\nDisallow: /\n",
    )
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is True
    assert result["disallow_all"] is False


def test_disallow_all_star_group_after_other_group(router):
    text = (
        "User-agent: Googlebot\n"
        "Disallow: /private\n"
        "\n"
        "User-agent: *\n"
        "Disallow: /\n"
    )
    router.add("https://x.example/robots.txt", text=text)
    assert site_assets.get_robots("https://x.example")["disallow_all"] is True


def test_disallow_all_multi_agent_group_with_star(router):
    router.add(
        "https://x.example/robots.txt",
        text="User-agent: Googlebot\nUser-agent: *\nDisallow: /\n",
    )
    assert site_assets.get_robots("https://x.example")["disallow_all"] is True


def test_disallow_all_stops_at_next_group(router):
    text = (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "\n"
        "User-agent: BadBot\n"
        "Disallow: /\n"
    )
    router.add("https://x.example/robots.txt", text=text)
    assert site_assets.get_robots("https://x.example")["disallow_all"] is False


# ---- sitemap ----------------------------------------------------------------


def test_get_sitemap_from_robots_hint(router):
    router.add("https://x.example/robots.txt",
               text="User-agent: *\nSitemap: https://x.example/sitemap.xml\n")
    router.add("https://x.example/sitemap.xml",
               text='<urlset><loc>https://x.example/a</loc><loc>https://x.example/b</loc></urlset>')
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is True
    assert result["is_index"] is False
    assert result["url_count_sampled"] == 2


def test_get_sitemap_index_detected(router):
    router.add("https://x.example/sitemap.xml",
               text="<sitemapindex><loc>https://x.example/s1.xml</loc></sitemapindex>")
    result = site_assets.get_sitemap("https://x.example")
    assert result["is_index"] is True


def test_get_sitemap_rejects_non_sitemap_content(router):
    """返回 200 但内容是 HTML 时不能当成 sitemap，且该候选明确记为 absent。"""
    router.add("https://x.example/sitemap.xml", text="<html><body>404 page</body></html>")
    router.add("https://x.example/sitemap_index.xml", status=404)
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is False
    assert result["state"] == "absent"
    assert result["error"] is None
    assert len(result["checked"]) >= 2
    states = {item["url"]: item["state"] for item in result["checked"]}
    assert states["https://x.example/sitemap.xml"] == "absent"
    assert states["https://x.example/sitemap_index.xml"] == "absent"
    skips = [item.get("skip") for item in result["checked"] if item["url"].endswith("/sitemap.xml")]
    assert "not a sitemap" in skips


def test_get_sitemap_absent(router):
    """全部候选都明确 404/410 才是 absent。"""
    router.add("https://x.example/sitemap.xml", status=404)
    router.add("https://x.example/sitemap_index.xml", status=410)
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is False
    assert result["state"] == "absent"
    assert result["url"] is None
    assert result["error"] is None


def test_get_sitemap_all_5xx_is_unknown(router):
    router.add("https://x.example/sitemap.xml", status=500)
    router.add("https://x.example/sitemap_index.xml", status=503)
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert result["error"]
    assert [item["state"] for item in result["checked"]] == ["unknown", "unknown"]
    assert all(item["error"] for item in result["checked"])


def test_get_sitemap_connection_failure_is_unknown(router):
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert result["error"]
    assert all(item["state"] == "unknown" for item in result["checked"])


def test_get_sitemap_checked_keeps_per_candidate_state(router):
    router.add("https://x.example/sitemap.xml", status=403)
    router.add("https://x.example/sitemap_index.xml", status=404)
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    states = {item["url"]: item["state"] for item in result["checked"]}
    assert states == {
        "https://x.example/sitemap.xml": "unknown",
        "https://x.example/sitemap_index.xml": "absent",
    }


# ---- favicon ----------------------------------------------------------------


def test_get_favicon_from_link_tag(router, demo_html):
    router.add("https://demo.example.org/static/favicon.png",
               status=200, content=b"\x89PNG-fake-icon-bytes",
               headers={"Content-Type": "image/png"})
    result = site_assets.get_favicon("https://demo.example.org", demo_html)
    assert result["url"] == "https://demo.example.org/static/favicon.png"
    assert result["exists"] is True
    assert result["state"] == "found"
    assert result["content_type"] == "image/png"
    assert result["sha256"]
    assert result["md5"]
    # 小图才带 base64
    assert result["base64"] is not None


def test_get_favicon_skips_html_response(router):
    """favicon 路径返回 HTML 错误页时不能当图标。"""
    router.add("https://x.example/favicon.ico", text="<html>nope</html>",
               headers={"Content-Type": "text/html"})
    router.add("https://x.example/favicon.png", status=404)
    router.add("https://x.example/apple-touch-icon.png", status=404)
    result = site_assets.get_favicon("https://x.example", "")
    assert result["url"] is None
    assert result["exists"] is False
    assert result["state"] == "absent"
    assert result["error"] == "no favicon found"


def test_get_favicon_all_timeout_is_unknown(router, demo_html):
    import requests

    def handler(url, params):
        if "favicon" in url or "apple-touch-icon" in url:
            raise requests.Timeout("timed out")
        return None

    router.add_handler(handler)
    result = site_assets.get_favicon("https://demo.example.org", demo_html)
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert result["error"].startswith("favicon fetch failed:")
    assert "timed out" in result["error"].lower()
    assert all(item["state"] == "unknown" for item in result["checked"])


def test_get_favicon_403_is_unknown_not_absent(router):
    router.add("https://x.example/favicon.ico", status=403)
    router.add("https://x.example/favicon.png", status=429)
    router.add("https://x.example/apple-touch-icon.png", status=503)
    result = site_assets.get_favicon("https://x.example", "")
    assert result["exists"] is None
    assert result["state"] == "unknown"
    assert result["error"].startswith("favicon fetch failed:")
    assert result["error"] != "no favicon found"


def test_get_favicon_large_image_has_no_base64(router):
    big = b"x" * 20_000
    router.add("https://x.example/favicon.ico", content=big,
               headers={"Content-Type": "image/x-icon"})
    result = site_assets.get_favicon("https://x.example", "")
    assert result["bytes"] == 20_000
    assert result["base64"] is None


# ---- build_assets 复用已抓结果 -------------------------------------------------


def test_build_assets_reuses_given_robots(router, demo_html):
    """传入 robots 时不应再请求 robots.txt。"""
    robots = {
        "url": "https://x.example/robots.txt",
        "exists": True,
        "status": 200,
        "sitemap_urls": [],
        "disallow_all": False,
        "content_preview": "",
        "error": None,
    }
    router.add("https://x.example/sitemap.xml", status=404)
    router.add("https://x.example/sitemap_index.xml", status=404)
    router.add("https://x.example/static/favicon.png", status=404)
    router.add("https://x.example/favicon.ico", status=404)
    router.add("https://x.example/favicon.png", status=404)
    router.add("https://x.example/apple-touch-icon.png", status=404)

    assets = website.build_assets("https://x.example", demo_html, robots=robots)

    assert assets["robots"] is robots
    assert not any("robots.txt" in url for url in router.calls)


# ---- 账号探测 ----------------------------------------------------------------------------


def test_probe_github_exists(router):
    router.add_json("https://api.github.com/users/octocat", {
        "login": "octocat", "name": "The Octocat", "public_repos": 8, "followers": 100,
    })
    result = probe.probe_github("octocat")
    assert result["exists"] is True
    assert result["signal"] == "http-200"
    assert result["checked"] is True
    assert result["profile"]["public_repos"] == 8


def test_probe_github_not_found(router):
    router.add_json("https://api.github.com/users/ghost", {"message": "Not Found"}, status=404)
    result = probe.probe_github("ghost")
    assert result["exists"] is False
    assert result["signal"] == "http-404"


def test_probe_github_rate_limited_is_not_not_found(router):
    """被限流必须标 unknown，绝不能伪装成"不存在"。"""
    router.add_json("https://api.github.com/users/who", {"message": "rate limited"}, status=403)
    result = probe.probe_github("who")
    assert result["exists"] is None
    assert result["signal"] == "rate-limited"


def test_probe_github_network_failure(router):
    result = probe.probe_github("someone")
    assert result["exists"] is None
    assert result["checked"] is True
    assert result["error"]


def test_probe_github_invalid_username():
    result = probe.probe_github("bad name with spaces")
    assert result["exists"] is None
    assert result["signal"] == "invalid"
    assert result["checked"] is False


def test_probe_zhihu_exists(router):
    router.add_json("https://www.zhihu.com/api/v4/members/demo", {"id": "abc", "name": "Demo"})
    result = probe.probe_zhihu("demo")
    assert result["exists"] is True
    assert result["profile"]["name"] == "Demo"


def test_probe_zhihu_500_explicit_not_found_is_false(router):
    """知乎 HTTP 500 + 明确「用户不存在」业务码/消息，才判为不存在。"""
    router.add_json(
        "https://www.zhihu.com/api/v4/members/ghost",
        {"error": {"code": 404, "message": "用户不存在"}},
        status=500,
    )
    result = probe.probe_zhihu("ghost")
    assert result["exists"] is False
    assert result["signal"] == "api-500"


def test_probe_zhihu_500_by_message_only_is_false(router):
    router.add_json(
        "https://www.zhihu.com/api/v4/members/gone",
        {"error": {"code": 10000, "message": "用户不存在"}},
        status=500,
    )
    result = probe.probe_zhihu("gone")
    assert result["exists"] is False
    assert result["signal"] == "api-500"


def test_probe_zhihu_500_without_business_signal_is_unknown(router):
    """空 body / 普通 500：不能当成不存在，必须 unknown + error。"""
    router.add("https://www.zhihu.com/api/v4/members/empty", status=500, text="")
    result = probe.probe_zhihu("empty")
    assert result["exists"] is None
    assert result["signal"] == "http-500"
    assert result["error"]

    router.add_json(
        "https://www.zhihu.com/api/v4/members/boom",
        {"error": {"code": 500, "message": "Internal Server Error"}},
        status=500,
    )
    result = probe.probe_zhihu("boom")
    assert result["exists"] is None
    assert result["signal"] == "http-500"
    assert result["error"]


def test_probe_bilibili_by_uid(router):
    router.add_json("https://api.bilibili.com/x/web-interface/card", {
        "code": 0, "data": {"card": {"name": "UP", "fans": 42, "sign": "hi",
                                     "level_info": {"current_level": 5}}},
    })
    result = probe.probe_bilibili("12345")
    assert result["exists"] is True
    assert result["profile"]["name"] == "UP"
    assert result["profile"]["level"] == 5


def test_probe_bilibili_username_requires_uid():
    result = probe.probe_bilibili("someusername")
    assert result["exists"] is None
    assert result["signal"] == "invalid"
    assert result["checked"] is False
    assert "numeric UID" in result["error"]


def test_probe_bilibili_risk_control_is_unknown(router):
    router.add_json("https://api.bilibili.com/x/web-interface/card", {"code": -412, "message": "blocked"})
    result = probe.probe_bilibili("999")
    assert result["exists"] is None
    assert result["signal"] == "blocked"


def test_probe_juejin_has_no_signal():
    """掘金匿名接口对任何 ID 都返回空用户，只能如实标 unknown。"""
    result = probe.probe_juejin("929899421461885")
    assert result["exists"] is None
    assert result["signal"] == "no-public-signal"
    assert result["checked"] is False


def test_probe_weibo_has_no_public_signal(router):
    """微博匿名访问拿不到稳定信号：不发请求，诚实降级 unknown。"""
    result = probe.probe_weibo("1234567890")
    assert result["exists"] is None
    assert result["signal"] == "no-public-signal"
    assert result["checked"] is False
    assert result["error"]
    assert router.calls == []


def test_probe_weibo_invalid_uid():
    result = probe.probe_weibo("not-a-uid")
    assert result["exists"] is None
    assert result["signal"] == "invalid"
    assert result["checked"] is False


def test_probe_unsupported_platform():
    result = probe.probe_account("myspace", "tom")
    assert result["signal"] == "unsupported"
    assert "unsupported platform" in result["error"]


def test_platform_aliases():
    assert probe.normalize_platform("知乎") == "zhihu"
    assert probe.normalize_platform("B站") == "bilibili"
    assert probe.normalize_platform("GitHub") == "github"


def test_probe_account_never_raises(router, monkeypatch):
    """单个探测异常不能让整条命令失败。"""
    def boom(username):
        raise RuntimeError("kaboom")

    monkeypatch.setitem(probe.PROBES, "github", boom)
    result = probe.probe_account("github", "x")
    assert result["error"].startswith("RuntimeError")
    assert result["exists"] is None


def test_supported_platforms_cover_required_set():
    assert set(probe.supported_platforms()) >= {
        "github", "juejin", "weibo", "zhihu", "bilibili",
    }


# ---- 统一账号格式校验 validate_username --------------------------------------


@pytest.mark.parametrize(
    "platform, username, expected",
    [
        ("github", "octocat", True),
        ("github", "a-b-c", True),
        ("github", "a" * 39, True),
        ("github", "-bad", False),
        ("github", "bad-", False),
        ("github", "bad--name", False),
        ("github", "bad_name", False),
        ("github", "a" * 40, False),
        ("gh", "octocat", True),
        ("zhihu", "demo-user", True),
        ("zhihu", "bad token", False),
        ("zhihu", "bad/token", False),
        ("zhihu", "", False),
        ("bilibili", "12345", True),
        ("bilibili", "someusername", False),
        ("juejin", "929899421461885", True),
        ("juejin", "demo", False),
        ("weibo", "1234567890", True),
        ("weibo", "demo", False),
        ("知乎", "demo", True),
        ("B站", "12345", True),
    ],
)
def test_validate_username_rules(platform, username, expected):
    result = probe.validate_username(platform, username)
    assert result["validated"] is expected
    if expected:
        assert result["validation_error"] is None
    else:
        assert result["validation_error"]


def test_validate_username_unsupported_platform():
    result = probe.validate_username("myspace", "tom")
    assert result["platform"] == "myspace"
    assert result["validated"] is False
    assert result["validation_error"] == "unsupported platform"


def test_validate_username_normalizes_platform_alias():
    result = probe.validate_username("GitHub", "octocat")
    assert result["platform"] == "github"
    assert result["validated"] is True


def test_account_reuses_unified_validation_and_matches_probe(router):
    from core import account

    data = account.collect_account("github", "octocat")
    assert data["validated"] is True
    assert "validation_error" not in data

    bad = account.collect_account("github", "bad name")
    assert bad["validated"] is False
    assert bad["validation_error"]

    unknown = account.collect_account("myspace", "tom")
    assert unknown["validated"] is False
    assert unknown["validation_error"] == "unsupported platform"

    for platform, username in [
        ("github", "bad name"),
        ("github", "octocat"),
        ("zhihu", "bad/token"),
        ("zhihu", "demo"),
        ("bilibili", "not-uid"),
        ("bilibili", "12345"),
        ("juejin", "abc"),
        ("weibo", "abc"),
    ]:
        collected = account.collect_account(platform, username, with_probe=True)
        assert collected["validated"] == (collected["probe"]["signal"] != "invalid"), (
            platform,
            username,
            collected["validated"],
            collected["probe"]["signal"],
        )
        assert collected["probe"]["signal"] == "invalid" or collected["validated"] is True


# ---- phone 失败可见 / website 资产错误汇总 -------------------------------------


def test_collect_phone_unreachable_reports_error(router):
    from core import phone

    result = phone.collect_phone("https://unreachable.example")
    assert result["url"] == "https://unreachable.example"
    assert result["phones"] == []
    assert result["count"] == 0
    assert result["ok"] is False
    assert result["error"]


def test_collect_phone_http_error_surfaces_status(router):
    from core import phone

    router.add("https://blocked.example", status=403)
    result = phone.collect_phone("https://blocked.example")
    assert result["ok"] is False
    assert "403" in result["error"]
    assert result["phones"] == []


def test_collect_phone_success(router, demo_html):
    from core import phone

    router.add("https://demo.example.org", text=demo_html)
    result = phone.collect_phone("demo.example.org")
    assert result["ok"] is True
    assert result["error"] is None
    assert result["count"] == len(result["phones"]) > 0


def test_get_contact_info_does_not_swallow_fetch_failure(router):
    info = website.get_contact_info("https://unreachable.example")
    assert info["ok"] is False
    assert info["error"]
    assert info["emails"] == []
    assert info["phones"] == []


def test_collect_website_aggregates_asset_unknown_errors(router, demo_html):
    router.add("https://demo.example.org", text=demo_html)
    router.add("https://demo.example.org/robots.txt", status=403)
    router.add("https://demo.example.org/sitemap.xml", status=500)
    router.add("https://demo.example.org/sitemap_index.xml", status=500)
    for path in ("/static/favicon.png", "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=503)

    info = website.collect_website("demo.example.org", enrich=False)

    assert info["assets"]["robots"]["state"] == "unknown"
    assert info["assets"]["sitemap"]["state"] == "unknown"
    assert info["assets"]["favicon"]["state"] == "unknown"
    for prefix in ("robots:", "sitemap:", "favicon:"):
        assert any(e.startswith(prefix) for e in info["asset_errors"])
        assert any(e.startswith(prefix) for e in info["errors"])
    assert set(info["asset_errors"]).issubset(set(info["errors"]))
