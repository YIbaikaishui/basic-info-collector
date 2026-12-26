"""B1-7 HTTP / website 精硬测试（离线）。

覆盖：FetchResult 新字段、重定向历史、流式 max_bytes 截断、响应头大小写无关、
解码优先级（Header charset → BOM → meta → gb18030 回退）、HTMLParser 解析
（属性顺序/单双引号/实体）、JSON-LD 安全摘要、安全响应头、assets 以最终 URL 为 base。
"""

from __future__ import annotations

import json

import requests

from conftest import FakeResponse
from core import http, site_assets, website
from core import http as http_module


# ---- FetchResult / http 基础 -------------------------------------------------


def test_fetch_result_new_fields_and_requested_url(router):
    router.add_json("https://api.example/data", {"ok": 1})
    result = http.fetch("https://api.example/data")
    assert result.requested_url == "https://api.example/data"
    assert result.url == "https://api.example/data"
    assert result.history == []
    assert result.truncated is False
    assert result.encoding == "utf-8"

    defaults = http.FetchResult()
    assert defaults.requested_url == ""
    assert defaults.history == []
    assert defaults.encoding == ""
    assert defaults.truncated is False


def test_fetch_records_redirect_history(router):
    hop = FakeResponse(
        301, "", headers={"Location": "https://final.example/landing"},
        url="https://start.example/old",
    )
    final = FakeResponse(
        200, "hello", headers={"Content-Type": "text/html"},
        url="https://final.example/landing", history=[hop],
    )

    def handler(url, params):
        if url == "https://start.example/old":
            return final
        return None

    router.add_handler(handler)
    result = http.fetch("https://start.example/old")
    assert result.ok is True
    assert result.requested_url == "https://start.example/old"
    assert result.url == "https://final.example/landing"
    assert result.history == [
        {
            "status": 301,
            "url": "https://start.example/old",
            "location": "https://final.example/landing",
        }
    ]


def test_fetch_max_bytes_streams_and_truncates(router):
    router.add("https://big.example/file", content=b"a" * 10_000,
               headers={"Content-Type": "text/plain"})
    result = http.fetch("https://big.example/file", max_bytes=100)
    assert result.ok is True
    assert result.truncated is True
    assert result.content == b"a" * 100
    assert len(result.text) == 100

    router.add("https://small.example/file", text="tiny")
    small = http.fetch("https://small.example/file", max_bytes=100)
    assert small.truncated is False
    assert small.content == b"tiny"


def test_get_header_is_case_insensitive():
    headers = {"server": "nginx", "CONTENT-type": "text/html; charset=utf-8"}
    assert http.get_header(headers, "Server") == "nginx"
    assert http.get_header(headers, "Content-Type") == "text/html; charset=utf-8"
    assert http.get_header(headers, "X-Missing", "fallback") == "fallback"
    assert http.get_header(None, "Server") == ""


# ---- 解码优先级 --------------------------------------------------------------


def test_decode_body_header_charset_wins():
    body = "中文页面".encode("gbk")
    text, encoding = http.decode_body(body, {"Content-Type": "text/html; charset=GBK"})
    assert text == "中文页面"
    assert encoding == "gb18030"


def test_decode_body_bom_before_meta():
    body = "\ufeff中文页面".encode("utf-8")
    html = body + b'<meta charset="gbk">'
    text, encoding = http.decode_body(html, {})
    assert encoding == "utf-8"
    assert "中文页面" in text


def test_decode_body_meta_charset():
    html = '<html><head><meta charset="gbk"><title>中文标题</title></head></html>'
    body = html.encode("gbk")
    text, encoding = http.decode_body(body, {"Content-Type": "text/html"})
    assert encoding == "gb18030"
    assert "中文标题" in text


def test_decode_body_gb18030_fallback_without_declaration():
    body = "<title>中文标题</title>".encode("gb18030")
    text, encoding = http.decode_body(body, {"Content-Type": "text/html"})
    assert encoding == "gb18030"
    assert "中文标题" in text


def test_decode_body_utf8_default():
    body = "plain ascii & 中文".encode("utf-8")
    text, encoding = http.decode_body(body, {"Content-Type": "text/html"})
    assert encoding == "utf-8"
    assert text == "plain ascii & 中文"


# ---- parse_basic：HTMLParser 容错 --------------------------------------------


def test_parse_basic_handles_attr_order_quotes_and_entities():
    html = """
    <HTML LANG='ja'>
    <head>
      <title>  A &amp; B &lt;tag&gt;  </title>
      <meta content="Desc &quot;quoted&quot; &amp; more" name='description'>
      <meta content='kw1, kw2' name=keywords>
      <meta content="OG Title" property="og:title">
      <meta property='og:site_name' content='Site &lt;Name&gt;'>
      <link href="/canonical" rel="alternate canonical">
    </head><body></body></HTML>
    """
    basic = website.parse_basic("https://x.example", html, 200)
    assert basic["title"] == "A & B <tag>"
    assert basic["description"] == 'Desc "quoted" & more'
    assert basic["keywords"] == "kw1, kw2"
    assert basic["open_graph"]["title"] == "OG Title"
    assert basic["open_graph"]["site_name"] == "Site <Name>"
    assert basic["canonical"] == "/canonical"
    assert basic["language"] == "ja"
    assert basic["final_url"] == "https://x.example"
    assert basic["encoding"] is None


def test_parse_basic_records_final_url_and_encoding():
    basic = website.parse_basic(
        "https://x.example", "<title>T</title>", 200,
        final_url="https://y.example/landing", encoding="gb18030",
    )
    assert basic["url"] == "https://x.example"
    assert basic["final_url"] == "https://y.example/landing"
    assert basic["encoding"] == "gb18030"


def test_parse_basic_json_ld_is_bounded_and_tolerates_malformed():
    items = [
        {"@type": "Organization", "name": "Demo", "url": "https://demo.example"},
        {"@type": ["WebSite", "Thing"], "name": "N" * 500, "email": "a@b.example"},
        {"@type": "Article", "name": "Third"},
        {"@type": "Article", "name": "Fourth"},
        {"@type": "Article", "name": "Fifth"},
        {"@type": "Article", "name": "Sixth"},
    ]
    html = (
        '<script type="application/ld+json">{not valid json</script>'
        '<script type="application/ld+json">'
        + json.dumps({"@graph": items})
        + "</script>"
        '<script type="application/ld+json">'
        + json.dumps(items)
        + "</script>"
    )
    basic = website.parse_basic("https://x.example", html, 200)
    json_ld = basic["structured_data"]["json_ld"]
    assert len(json_ld) == 5
    assert json_ld[0]["type"] == "Organization"
    assert json_ld[0]["name"] == "Demo"
    assert json_ld[1]["type"] == ["WebSite", "Thing"]
    # 单字段长度上限 200
    assert len(json_ld[1]["name"]) == 200
    assert json_ld[1]["email"] == "a@b.example"
    assert [item.get("name") for item in json_ld[2:]] == ["Third", "Fourth", "Fifth"]


def test_parse_basic_json_ld_garbage_does_not_crash():
    html = '<script type="application/ld+json">null</script><script type="application/ld+json">[1,2]</script>'
    basic = website.parse_basic("https://x.example", html, 200)
    assert basic["structured_data"] == {"json_ld": []}


# ---- build_server / security_headers -----------------------------------------


def test_build_server_case_insensitive():
    server = website.build_server(
        "https://x.example",
        {"server": "nginx", "x-powered-by": "Express", "content-type": "text/html",
         "connection": "keep-alive"},
    )
    assert server == {
        "url": "https://x.example",
        "server": "nginx",
        "powered_by": "Express",
        "content_type": "text/html",
        "connection": "keep-alive",
    }


def test_security_headers_present_and_absent_are_factual():
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "X-Frame-Options": "DENY",
        "x-content-type-options": "nosniff",
    }
    result = website.build_security_headers(headers)
    assert result["hsts"] == {"present": True, "value": headers["strict-transport-security"]}
    assert result["csp"]["present"] is True
    assert result["x_frame_options"] == {"present": True, "value": "DENY"}
    assert result["x_content_type_options"]["present"] is True
    assert result["referrer_policy"] == {"present": False, "value": ""}
    assert result["permissions_policy"] == {"present": False, "value": ""}
    notes = result["notes"]
    assert "hsts: max-age=31536000" in notes
    assert "hsts: includes subdomains" in notes
    assert "csp: allows 'unsafe-inline'" in notes
    assert "x_content_type_options: nosniff" in notes
    assert "referrer_policy: not set" in notes
    assert "permissions_policy: not set" in notes


def test_security_headers_empty_notes_are_all_not_set():
    result = website.build_security_headers({})
    for key in ("hsts", "csp", "x_frame_options", "x_content_type_options",
                "referrer_policy", "permissions_policy"):
        assert result[key] == {"present": False, "value": ""}
    assert sum("not set" in note for note in result["notes"]) == 6


# ---- collect_website：重定向 / 最终 URL / insecure ----------------------------


def test_collect_website_redirect_uses_final_url_for_assets(router, demo_html):
    hop = FakeResponse(
        301, "", headers={"Location": "https://final.example/landing"},
        url="https://start.example/",
    )
    final = FakeResponse(
        200, demo_html,
        headers={"Content-Type": "text/html", "Server": "nginx"},
        url="https://final.example/landing", history=[hop],
    )
    router.add_handler(
        lambda url, params: final if url == "https://start.example" else None
    )
    router.add("https://final.example/robots.txt", text="User-agent: *\nDisallow: /admin\n")
    router.add("https://final.example/sitemap.xml", text="<urlset><loc>https://final.example/</loc></urlset>")
    router.add("https://final.example/static/favicon.png", status=404)
    router.add("https://final.example/favicon.ico", status=404)
    router.add("https://final.example/favicon.png", status=404)
    router.add("https://final.example/apple-touch-icon.png", status=404)

    info = website.collect_website("https://start.example", enrich=False)

    assert info["basic"]["url"] == "https://start.example"
    assert info["basic"]["final_url"] == "https://final.example/landing"
    assert info["fetch"] == {
        "ok": True,
        "status": 200,
        "final_url": "https://final.example/landing",
        "insecure": False,
        "redirect_count": 1,
        "elapsed": info["fetch"]["elapsed"],
        "truncated": False,
    }
    assert isinstance(info["fetch"]["elapsed"], float)
    assert info["redirects"] == [
        {
            "status": 301,
            "url": "https://start.example/",
            "location": "https://final.example/landing",
        }
    ]
    assert info["assets"]["final_domain"] == "final.example"
    assert info["robots"]["url"] == "https://final.example/robots.txt"
    assert info["assets"]["robots"]["url"] == "https://final.example/robots.txt"
    assert info["server"]["url"] == "https://final.example/landing"
    assert info["security_headers"]["hsts"]["present"] is False
    # 资产与 robots 都只打最终站点，不再打起点站
    assert not any("start.example" in url for url in router.calls if url != "https://start.example")


def test_collect_website_exposes_insecure_fetch(monkeypatch, router, demo_html):
    state = {"first": True}

    def request(method, url, **kwargs):
        if url == "https://insecure.example" and state["first"]:
            state["first"] = False
            raise requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED")
        return router(method, url, **kwargs)

    router.add("https://insecure.example", text=demo_html, headers={"Content-Type": "text/html"})
    for path in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/favicon.ico",
                 "/favicon.png", "/apple-touch-icon.png", "/static/favicon.png"):
        router.add("https://insecure.example" + path, status=404)
    monkeypatch.setattr(http_module, "request", request)

    info = website.collect_website("insecure.example", enrich=False)
    assert info["fetch"]["ok"] is True
    assert info["fetch"]["insecure"] is True
    assert info["insecure"] is True


def test_collect_website_decodes_gb18030_page(router):
    html = "<html><head><title>中文标题</title></head><body>内容</body></html>"
    router.add(
        "https://cn.example",
        content=html.encode("gb18030"),
        headers={"Content-Type": "text/html"},
    )
    router.add("https://cn.example/robots.txt", status=404)
    router.add("https://cn.example/sitemap.xml", status=404)
    router.add("https://cn.example/sitemap_index.xml", status=404)
    for path in ("/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://cn.example" + path, status=404)

    info = website.collect_website("cn.example", enrich=False)
    assert info["basic"]["encoding"] == "gb18030"
    assert info["basic"]["title"] == "中文标题"


def test_collect_website_exposes_structured_data(router, demo_html):
    router.add("https://demo.example.org", text=demo_html)
    router.add("https://demo.example.org/robots.txt", status=404)
    router.add("https://demo.example.org/sitemap.xml", status=404)
    router.add("https://demo.example.org/sitemap_index.xml", status=404)
    for path in ("/static/favicon.png", "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=404)

    info = website.collect_website("demo.example.org", enrich=False)
    assert info["structured_data"] == {"json_ld": []}
    assert info["structured_data"] == info["basic"]["structured_data"]
    assert info["assets"]["final_domain"] == "demo.example.org"
    assert info["fetch"]["redirect_count"] == 0
    assert info["redirects"] == []


# ---- site_assets：max_bytes 与大小写无关响应头 --------------------------------


def test_site_assets_limits_are_passed_to_fetch(router, monkeypatch):
    seen = []
    real_fetch = site_assets.fetch

    def spy(url, **kwargs):
        seen.append((url, kwargs.get("max_bytes")))
        return real_fetch(url, **kwargs)

    monkeypatch.setattr(site_assets, "fetch", spy)
    router.add("https://x.example/robots.txt", text="User-agent: *\nAllow: /\n")
    router.add("https://x.example/sitemap.xml", text="<urlset></urlset>")
    router.add("https://x.example/favicon.ico", content=b"\x89PNG\r\n\x1a\nfake",
               headers={"content-type": "image/png"})

    robots = site_assets.get_robots("https://x.example")
    sitemap = site_assets.get_sitemap("https://x.example")
    favicon = site_assets.get_favicon("https://x.example", "")

    assert robots["exists"] is True
    assert sitemap["exists"] is True
    assert favicon["content_type"] == "image/png"
    by_url = {url: limit for url, limit in seen}
    assert by_url["https://x.example/robots.txt"] == 8192
    assert by_url["https://x.example/sitemap.xml"] == 65536
    assert by_url["https://x.example/favicon.ico"] == 2 * 1024 * 1024


def test_robots_large_file_is_truncated_and_marked(router):
    content = "User-agent: *\n" + "x" * 9000
    router.add("https://x.example/robots.txt", text=content)
    result = site_assets.get_robots("https://x.example")
    assert result["exists"] is True
    assert result["truncated"] is True
    assert len(result["content_preview"]) == 2000


def test_sitemap_large_file_is_truncated_and_marked(router):
    locs = "".join(f"<loc>https://x.example/p{i}</loc>" for i in range(3000))
    router.add("https://x.example/sitemap.xml", text=f"<urlset>{locs}</urlset>")
    result = site_assets.get_sitemap("https://x.example")
    assert result["exists"] is True
    assert result["truncated"] is True
    assert 0 < result["url_count_sampled"] < 3000
    assert result["checked"][0]["truncated"] is True


def test_favicon_size_cap_two_megabytes(router):
    body = b"\x89PNG\r\n\x1a\n" + b"x" * (2 * 1024 * 1024 + 500)
    router.add("https://x.example/favicon.ico", content=body,
               headers={"Content-Type": "image/png"})
    result = site_assets.get_favicon("https://x.example", "")
    assert result["exists"] is True
    assert result["bytes"] == 2 * 1024 * 1024
    assert result["truncated"] is True
    assert result["base64"] is None
