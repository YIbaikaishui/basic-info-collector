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
    assert result["status"] == 404
    assert result["content_preview"] == ""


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
    """返回 200 但内容是 HTML 时不能当成 sitemap。"""
    router.add("https://x.example/sitemap.xml", text="<html><body>404 page</body></html>")
    router.add("https://x.example/sitemap_index.xml", status=404)
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is False
    assert len(result["checked"]) >= 2


def test_get_sitemap_absent(router):
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is False
    assert result["url"] is None


# ---- favicon ----------------------------------------------------------------


def test_get_favicon_from_link_tag(router, demo_html):
    router.add("https://demo.example.org/static/favicon.png",
               status=200, content=b"\x89PNG-fake-icon-bytes",
               headers={"Content-Type": "image/png"})
    result = site_assets.get_favicon("https://demo.example.org", demo_html)
    assert result["url"] == "https://demo.example.org/static/favicon.png"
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
    assert result["error"] == "no favicon found"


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


def test_probe_zhihu_uses_500_as_not_found(router):
    """知乎对查无此人返回 500，这是平台特性，不是服务故障。"""
    router.add_json("https://www.zhihu.com/api/v4/members/ghost", {}, status=500)
    result = probe.probe_zhihu("ghost")
    assert result["exists"] is False
    assert result["signal"] == "api-500"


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
    assert result["signal"] == "uid-required"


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


def test_probe_weibo_blocked(router):
    router.add("https://m.weibo.cn/api/container/getIndex", status=432)
    result = probe.probe_weibo("1234567890")
    assert result["exists"] is None
    assert result["signal"] == "blocked"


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
