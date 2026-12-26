"""collect dossier 的离线测试。

覆盖：全维度 ok、website 复用不重复请求、单维度超时/异常降级不丢其它维度、
--dkim 合并、Markdown 报告结构、--save、--compact、缺参与非法参数。
"""

from __future__ import annotations

import json

import cli
from conftest import FakeResponse
from core import dossier as dossier_module
from core import domain_whois as whois_module
from core import tls as tls_module
from core import website as website_module


def run_cli(monkeypatch, argv):
    captured = {}
    monkeypatch.setattr(cli, "emit", lambda output: captured.update(output) or 0)
    code = cli.main(argv)
    return code, captured


def doh_handler(dkim_selector=None):
    def handler(url, params):
        if "dns-query" not in url and "dns.google" not in url:
            return None
        name = params.get("name", "")
        rtype = params.get("type", "")
        if name.startswith("_dmarc."):
            raw = ['"v=DMARC1; p=reject; rua=mailto:dmarc@demo.example.org"']
        elif "._domainkey." in name:
            selector = name.split("._domainkey.")[0]
            raw = ['"v=DKIM1; k=rsa; p=abc"'] if selector == dkim_selector else []
        else:
            by_type = {
                "A": ["1.2.3.4"],
                "AAAA": ["2001:db8::1"],
                "MX": ["10 aspmx.l.google.com"],
                "TXT": ['"v=spf1 include:_spf.google.com -all"'],
                "NS": ["ns1.cloudflare.com"],
                "CNAME": [],
            }
            raw = by_type.get(rtype, [])
        payload = {"Status": 0, "Answer": [{"data": value} for value in raw]}
        return FakeResponse(
            200, json.dumps(payload), {"Content-Type": "application/json"}
        )

    return handler


def fake_whois(domain):
    return {
        "domain": domain,
        "registrar": "Example Registrar, Inc.",
        "creation_date": "2000-01-01",
        "expiration_date": "2030-01-01",
        "updated_date": "2026-01-01",
        "status": "clientTransferProhibited",
        "name_servers": "ns1.cloudflare.com",
        "emails": "",
        "phone": "",
        "org": "Example Org",
        "country": "US",
        "state": "",
        "city": "",
    }


def fake_tls(host, port=443, timeout=8.0):
    return {
        "host": host,
        "ok": True,
        "trusted": True,
        "issuer": "DigiCert",
        "issuer_org": "DigiCert Inc",
        "subject": host,
        "san": [host, "www." + host],
        "san_count": 2,
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
        "days_remaining": 200,
        "is_expired": False,
        "error": None,
    }


def wire_site_routes(router, demo_html, dkim_selector=None):
    router.add(
        "https://demo.example.org",
        text=demo_html,
        headers={
            "Server": "nginx",
            "X-Powered-By": "Express",
            "Content-Type": "text/html",
        },
    )
    router.add(
        "https://demo.example.org/robots.txt",
        text="User-agent: *\nDisallow: /admin\n",
    )
    router.add("https://demo.example.org/sitemap.xml", status=404)
    router.add("https://demo.example.org/sitemap_index.xml", status=404)
    for path in ("/static/favicon.png", "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=404)
    router.add_handler(doh_handler(dkim_selector))
    router.add_json(
        "http://ip-api.com/json/1.2.3.4",
        {
            "status": "success",
            "query": "1.2.3.4",
            "country": "United States",
            "countryCode": "US",
            "regionName": "California",
            "city": "Los Angeles",
            "isp": "Example ISP",
            "as": "AS13335 CLOUDFLARENET",
            "asname": "CLOUDFLARENET",
        },
    )


def wire_ok_site(router, demo_html, monkeypatch, dkim_selector=None):
    wire_site_routes(router, demo_html, dkim_selector=dkim_selector)
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)


def minimal_dossier():
    return {
        "target": "example.com",
        "domain": "example.com",
        "dimensions": {
            "website": {"status": "ok", "reason": "", "source": "https://example.com"},
            "dns": {"status": "ok", "reason": "", "source": "https://cloudflare-dns.com/dns-query"},
            "whois": {"status": "ok", "reason": "", "source": "whois"},
            "ip": {"status": "ok", "reason": "", "source": "ip-api"},
            "tls": {"status": "ok", "reason": "", "source": "tls"},
        },
        "website": None,
        "dns": {},
        "whois": {},
        "ip": {},
        "tls": {},
        "errors": [],
        "summary": {"ok": 5, "partial": 0, "error": 0, "skipped": 0},
        "dkim_requested": False,
    }


# ---- 采集与复用 --------------------------------------------------------------


def test_dossier_all_ok_reuses_website_dimensions(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)

    data = dossier_module.collect_dossier("demo.example.org")

    for name in ("website", "dns", "whois", "ip", "tls"):
        assert data["dimensions"][name]["status"] == "ok", data["dimensions"][name]
    assert data["dimensions"]["website"]["source"] == "https://demo.example.org"
    assert data["dimensions"]["dns"]["source"] == "https://cloudflare-dns.com/dns-query"
    assert data["dimensions"]["ip"]["source"] == "ip-api"
    assert data["summary"] == {"ok": 5, "partial": 0, "error": 0, "skipped": 0}
    assert data["errors"] == []
    assert data["dkim_requested"] is False

    # 主页只抓一次
    assert router.calls.count("https://demo.example.org") == 1
    # DNS 只查一轮：7 类记录（含 CAA）+ 1 条 DMARC = 8 次 DoH
    doh_calls = [url for url in router.calls if "dns-query" in url or "dns.google" in url]
    assert len(doh_calls) == 8
    # IP 归属只查一次
    geo_calls = [url for url in router.calls if "ip-api" in url or "ipinfo" in url]
    assert len(geo_calls) == 1

    # dns / ip / tls 直接复用 website 带回的结构
    assert data["dns"] == data["website"]["dns"]
    assert data["ip"] == data["website"]["ip"]
    assert data["tls"] == data["website"]["tls"]
    assert data["website"]["basic"]["title"] == "示例科技 - 企业官网"
    assert data["dns"]["records"]["A"] == ["1.2.3.4"]
    assert data["whois"]["registrar"] == "Example Registrar, Inc."


def test_dossier_dkim_merges_into_dns_dimension(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch, dkim_selector="default")

    data = dossier_module.collect_dossier("demo.example.org", with_dkim=True)

    assert data["dkim_requested"] is True
    assert data["dns"]["dkim_selectors"] == ["default"]
    assert data["website"]["dns"]["dkim_selectors"] == ["default"]
    assert data["dimensions"]["dns"]["status"] == "ok"
    # 只补查 DKIM selector（7 次：default/google/s1/s2/selector1/selector2/k1），不重跑整轮 DNS
    doh_calls = [url for url in router.calls if "dns-query" in url or "dns.google" in url]
    assert len(doh_calls) == 8 + 7

    markdown = dossier_module.render_markdown(data)
    assert "`dns.dkim_selectors`" in markdown
    assert "| dns | dkim_selectors | default |" in markdown


# ---- 降级与隔离 --------------------------------------------------------------


def test_dossier_whois_timeout_keeps_other_dimensions(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)
    monkeypatch.setattr(
        whois_module,
        "collect_whois",
        lambda domain: {"error": "timed out", "domain": domain},
    )

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["whois"] == {
        "status": "error",
        "reason": "timed out",
        "source": None,
    }
    for name in ("website", "dns", "ip", "tls"):
        assert data["dimensions"][name]["status"] == "ok"
    assert data["summary"] == {"ok": 4, "partial": 0, "error": 1, "skipped": 0}
    assert data["errors"] == ["whois: timed out"]

    markdown = dossier_module.render_markdown(data)
    assert "| whois | ERROR | - | timed out |" in markdown
    assert "- whois: error - timed out" in markdown


def test_dossier_whois_exception_is_isolated(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)

    def boom(domain):
        raise RuntimeError("registry down")

    monkeypatch.setattr(whois_module, "collect_whois", boom)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["whois"]["status"] == "error"
    assert "registry down" in data["dimensions"]["whois"]["reason"]
    assert data["dimensions"]["website"]["status"] == "ok"
    assert data["dimensions"]["dns"]["status"] == "ok"
    assert data["dimensions"]["ip"]["status"] == "ok"
    assert data["dimensions"]["tls"]["status"] == "ok"


def test_dossier_dns_failure_degrades_and_skips_ip(router, demo_html, monkeypatch):
    # 只注册主页与资产路由，不注册任何 DoH / IP 归属路由
    router.add("https://demo.example.org", text=demo_html, headers={"Server": "nginx"})
    router.add("https://demo.example.org/robots.txt", text="User-agent: *\nDisallow: /admin\n")
    router.add("https://demo.example.org/sitemap.xml", status=404)
    router.add("https://demo.example.org/sitemap_index.xml", status=404)
    for path in ("/static/favicon.png", "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=404)
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["website"]["status"] == "ok"
    assert data["dimensions"]["dns"]["status"] == "error"
    assert data["dimensions"]["dns"]["reason"]
    assert data["dimensions"]["ip"]["status"] == "skipped"
    assert "no A record" in data["dimensions"]["ip"]["reason"]
    assert data["dimensions"]["whois"]["status"] == "ok"
    assert data["dimensions"]["tls"]["status"] == "ok"
    assert data["summary"] == {"ok": 3, "partial": 0, "error": 1, "skipped": 1}


def test_dossier_website_exception_falls_back_to_other_dimensions(router, monkeypatch):
    wire_site_routes(router, "<html></html>")
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    def boom(target, enrich=True):
        raise RuntimeError("homepage parser exploded")

    monkeypatch.setattr(website_module, "collect_website", boom)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["website"] is None
    assert data["dimensions"]["website"]["status"] == "error"
    assert "homepage parser exploded" in data["dimensions"]["website"]["reason"]
    # 其它维度由回退采集补齐，不跟着丢
    assert data["dimensions"]["dns"]["status"] == "ok"
    assert data["dimensions"]["ip"]["status"] == "ok"
    assert data["dimensions"]["tls"]["status"] == "ok"
    assert data["dimensions"]["whois"]["status"] == "ok"
    assert data["dns"]["records"]["A"] == ["1.2.3.4"]
    assert data["ip"]["asn"] == "AS13335"
    assert data["summary"] == {"ok": 4, "partial": 0, "error": 1, "skipped": 0}


def test_dossier_unreachable_homepage_only_fails_website(router, monkeypatch):
    # 不注册主页路由，其余外部维度可用
    router.add_handler(doh_handler())
    router.add_json(
        "http://ip-api.com/json/1.2.3.4",
        {"status": "success", "query": "1.2.3.4", "country": "United States", "as": "AS13335 CLOUDFLARENET"},
    )
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["website"]["status"] == "error"
    assert "fetch:" in data["dimensions"]["website"]["reason"]
    assert data["dimensions"]["dns"]["status"] == "ok"
    assert data["dimensions"]["ip"]["status"] == "ok"
    assert data["dimensions"]["whois"]["status"] == "ok"
    assert data["dimensions"]["tls"]["status"] == "ok"


def test_dossier_untrusted_tls_is_partial(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)

    def untrusted_tls(host, port=443, timeout=8.0):
        result = fake_tls(host, port, timeout)
        result["trusted"] = False
        result["verification_error"] = "certificate not trusted: self signed"
        return result

    monkeypatch.setattr(tls_module, "collect_tls", untrusted_tls)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["tls"]["status"] == "partial"
    assert "self signed" in data["dimensions"]["tls"]["reason"]
    assert data["summary"]["partial"] == 1
    markdown = dossier_module.render_markdown(data)
    assert "| tls | PARTIAL | tls |" in markdown


# ---- Markdown 报告 -----------------------------------------------------------


def test_markdown_report_structure_and_determinism(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")

    markdown = dossier_module.render_markdown(data)

    # 确定性：同一份数据渲染两次完全一致
    assert markdown == dossier_module.render_markdown(data)
    assert markdown.endswith("\n")
    assert not markdown.endswith("\n\n")

    assert "# 尽调报告：demo.example.org" in markdown
    assert "basic-info-collector 1.4.0 (dossier)" in markdown
    # 维度状态表
    assert "| 维度 | 状态 | 来源 | 原因 |" in markdown
    assert "| website | OK | https://demo.example.org | - |" in markdown
    assert "| dns | OK | https://cloudflare-dns.com/dns-query | - |" in markdown
    assert "| whois | OK | whois | - |" in markdown
    assert "| ip | OK | ip-api | - |" in markdown
    assert "| tls | OK | tls | - |" in markdown
    # 已确认事实 + 字段来源路径
    assert "## 已确认事实" in markdown
    assert "| 维度 | 字段 | 值 | 来源 |" in markdown
    assert "| website | basic.title | 示例科技 - 企业官网 | `website.basic.title` |" in markdown
    assert "`dns.records.A`" in markdown
    assert "`whois.registrar`" in markdown
    assert "`ip.asn`" in markdown
    assert "`tls.issuer`" in markdown
    # 布尔值渲染为 是/否
    assert "| dns | spf.present | 是 | `dns.spf.present` |" in markdown
    assert "| tls | is_expired | 否 | `tls.is_expired` |" in markdown
    # 推断分栏
    assert "## 推断（派生解读，未经独立验证）" in markdown
    assert "| 维度 | 推断 | 依据 |" in markdown
    assert "由 MX 记录推断的邮件服务商：Google Workspace" in markdown
    assert "由 NS 记录推断的 DNS 托管商：Cloudflare" in markdown
    # 未能确认小节
    assert "## 未能确认" in markdown
    assert "whois.emails：注册局未返回" in markdown
    # 页脚计数
    assert "## 摘要" in markdown
    assert "维度：共 5 个（ok 5 / partial 0 / error 0 / skipped 0）" in markdown
    assert "已确认事实：" in markdown
    assert "推断：" in markdown
    assert "未能确认项：" in markdown
    assert "采集错误：0" in markdown
    # 默认中文报告不含英文旧版标题
    assert "Due Diligence Report" not in markdown
    assert "Confirmed facts" not in markdown
    assert "Dimension | Status" not in markdown


# ---- CLI ---------------------------------------------------------------------


def test_cli_dossier_json_envelope(monkeypatch):
    monkeypatch.setattr(
        dossier_module, "collect_dossier", lambda target, with_dkim=False: minimal_dossier()
    )
    code, payload = run_cli(monkeypatch, ["collect", "dossier", "example.com"])
    assert code == 0
    assert payload["status"] == "success"
    assert payload["command"] == "collect dossier"
    assert payload["data"]["dimensions"]["website"]["status"] == "ok"


def test_cli_dossier_missing_target_returns_error(monkeypatch):
    code, payload = run_cli(monkeypatch, ["collect", "dossier"])
    assert code == 0
    assert payload == {"status": "error", "message": "dossier 需要提供域名"}

    code, payload = run_cli(monkeypatch, ["collect", "dossier", "   "])
    assert payload["status"] == "error"


def test_cli_dossier_invalid_format_returns_error(monkeypatch):
    code, payload = run_cli(
        monkeypatch, ["collect", "dossier", "example.com", "--format", "xml"]
    )
    assert code == 0
    assert payload["status"] == "error"
    assert "--format" in payload["message"]


def test_cli_dossier_passes_dkim_flag(monkeypatch):
    captured = {}

    def fake_collect(target, with_dkim=False):
        captured["target"] = target
        captured["with_dkim"] = with_dkim
        return minimal_dossier()

    monkeypatch.setattr(dossier_module, "collect_dossier", fake_collect)
    code, payload = run_cli(
        monkeypatch, ["collect", "dossier", "example.com", "--dkim"]
    )
    assert payload["status"] == "success"
    assert captured == {"target": "example.com", "with_dkim": True}


def test_cli_dossier_markdown_stdout_and_save(router, demo_html, monkeypatch, tmp_path, capsys):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")
    monkeypatch.setattr(
        dossier_module,
        "collect_dossier",
        lambda target, with_dkim=False: data,
    )
    save_path = tmp_path / "nested" / "report.md"

    code = cli.main(
        [
            "collect",
            "dossier",
            "demo.example.org",
            "--format",
            "md",
            "--save",
            str(save_path),
        ]
    )

    assert code == 0
    stdout = capsys.readouterr().out
    assert stdout == save_path.read_text(encoding="utf-8")
    assert "# 尽调报告：demo.example.org" in stdout
    assert "| 维度 | 状态 | 来源 | 原因 |" in stdout
    assert "未能确认" in stdout
    assert "维度：共 5 个（ok 5" in stdout


def test_cli_dossier_json_save(router, demo_html, monkeypatch, tmp_path, capsys):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")
    monkeypatch.setattr(
        dossier_module,
        "collect_dossier",
        lambda target, with_dkim=False: data,
    )
    save_path = tmp_path / "report.json"

    code = cli.main(
        ["collect", "dossier", "demo.example.org", "--save", str(save_path)]
    )

    assert code == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    saved_payload = json.loads(save_path.read_text(encoding="utf-8"))
    assert saved_payload == stdout_payload
    assert saved_payload["status"] == "success"
    assert saved_payload["command"] == "collect dossier"
    assert saved_payload["data"]["dimensions"]["website"]["status"] == "ok"


def test_cli_dossier_save_failure_returns_error(monkeypatch, tmp_path):
    monkeypatch.setattr(
        dossier_module, "collect_dossier", lambda target, with_dkim=False: minimal_dossier()
    )
    # 目标路径是已存在的目录，写入必然失败
    code, payload = run_cli(
        monkeypatch,
        ["collect", "dossier", "example.com", "--format", "md", "--save", str(tmp_path)],
    )
    assert code == 0
    assert payload["status"] == "error"
    assert "保存报告失败" in payload["message"]


def test_cli_dossier_compact_is_single_line(monkeypatch, capsys):
    monkeypatch.setattr(
        dossier_module, "collect_dossier", lambda target, with_dkim=False: minimal_dossier()
    )
    code = cli.main(["collect", "dossier", "example.com", "--compact"])
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["command"] == "collect dossier"

    code = cli.main(["--compact", "collect", "dossier", "example.com"])
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "success"

    # --compact 放在 collect 与 dossier 之间也要生效
    code = cli.main(["collect", "--compact", "dossier", "example.com"])
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "success"


# ---- 中文报告 / 语言切换 / 安全转义 ------------------------------------------


def test_markdown_english_lang_keeps_english_report(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")

    english = dossier_module.render_markdown(data, lang="en")
    assert english.startswith("# Due Diligence Report: demo.example.org")
    assert "## Confirmed facts" in english
    assert "| dns | spf.present | yes | `dns.spf.present` |" in english
    assert "Dimensions: 5 total - 5 ok, 0 partial, 0 error, 0 skipped" in english
    assert "已确认事实" not in english

    # 中文与英文都保持确定性
    assert english == dossier_module.render_markdown(data, lang="en")
    assert dossier_module.render_markdown(data, lang="zh") == dossier_module.render_markdown(data)


def test_cli_dossier_lang_flag(monkeypatch, capsys):
    monkeypatch.setattr(
        dossier_module, "collect_dossier", lambda target, with_dkim=False: minimal_dossier()
    )
    code = cli.main(["collect", "dossier", "example.com", "--format", "md", "--lang", "en"])
    assert code == 0
    out = capsys.readouterr().out
    assert "# Due Diligence Report: example.com" in out

    code = cli.main(["collect", "dossier", "example.com", "--format", "md", "--lang", "fr"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "--lang" in payload["message"]


def test_markdown_escapes_malicious_target_and_html_title():
    data = minimal_dossier()
    data["target"] = "evil<script>alert(1)</script>"
    data["domain"] = "exa<mple>.com & `x`"
    data["website"] = {
        "basic": {
            "url": "https://evil.example",
            "status_code": 200,
            "title": "Hello <script>alert(1)</script> | a\nb",
            "description": "A & B > C",
        },
        "contact": {"emails": ["ops@evil.example"], "phones": [], "addresses": []},
        "server": {"server": "nginx | proxy"},
        "robots": {"exists": True, "content": ""},
        "assets": {
            "robots": {"exists": True, "state": "found", "error": None},
            "sitemap": {"exists": False, "state": "absent", "error": None},
            "favicon": {"exists": False, "state": "absent", "error": "no favicon found"},
        },
        "icp": None,
        "errors": [],
        "asset_errors": [],
    }

    markdown = dossier_module.render_markdown(data)

    assert "<script>" not in markdown
    assert "evil&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "exa&lt;mple&gt;.com &amp; 'x'" in markdown
    # 标题里的 HTML 被实体转义，管道被转义，换行折叠成单行
    assert "Hello &lt;script&gt;alert(1)&lt;/script&gt; \\| a b" in markdown
    assert "A &amp; B &gt; C" in markdown
    assert "nginx \\| proxy" in markdown
    row = next(line for line in markdown.splitlines() if "basic.title" in line)
    # 转义后的 \| 不算列分隔符：仍是 4 列 / 5 个分隔管道
    assert row.replace("\\|", "").count("|") == 5


def test_cell_truncates_and_keeps_entities_intact():
    long_text = "x" * 400
    cell = dossier_module._cell(long_text)
    assert len(cell) == 200
    assert cell.endswith("...")
    assert dossier_module._cell(True) == "是"
    assert dossier_module._cell(False) == "否"
    assert dossier_module._cell(True, "en") == "yes"
    assert dossier_module._cell("a|b\nc") == "a\\|b c"
    assert dossier_module._cell("`code`") == "`code`"
    assert dossier_module._cell("<b>&</b>") == "&lt;b&gt;&amp;&lt;/b&gt;"


def test_unknown_assets_are_not_confirmed_facts():
    data = minimal_dossier()
    data["website"] = {
        "basic": {"url": "https://x.example", "status_code": 200, "title": "X"},
        "contact": {"emails": [], "phones": [], "addresses": []},
        "server": {},
        "robots": {"exists": None, "content": ""},
        "assets": {
            "robots": {"exists": None, "state": "unknown", "error": "HTTP 403"},
            "sitemap": {"exists": None, "state": "unknown", "error": "HTTP 500"},
            "favicon": {
                "exists": None,
                "state": "unknown",
                "error": "favicon fetch failed: Timeout: read timed out",
            },
        },
        "icp": None,
        "errors": ["robots: HTTP 403", "sitemap: HTTP 500", "favicon: favicon fetch failed: Timeout"],
        "asset_errors": ["robots: HTTP 403", "sitemap: HTTP 500", "favicon: favicon fetch failed: Timeout"],
    }

    markdown = dossier_module.render_markdown(data)
    facts_section = markdown.split("## 已确认事实", 1)[1].split("## 推断", 1)[0]
    unverified_section = markdown.split("## 未能确认", 1)[1].split("## 摘要", 1)[0]

    assert "robots.exists" not in facts_section
    assert "assets.sitemap.exists" not in facts_section
    assert "website.robots：无法确认 - HTTP 403" in unverified_section
    assert "website.assets.sitemap：无法确认 - HTTP 500" in unverified_section
    assert "website.assets.favicon：无法确认 - favicon fetch failed" in unverified_section


def test_no_contact_absence_claim_unless_homepage_is_2xx():
    # 主页 404：不能说"首页未发现邮箱/电话"
    data = minimal_dossier()
    data["website"] = {
        "basic": {"url": "https://x.example", "status_code": 404},
        "contact": {"emails": [], "phones": [], "addresses": []},
        "server": {},
        "robots": {"exists": False, "content": ""},
        "assets": {
            "robots": {"exists": False, "state": "absent", "error": None},
            "sitemap": {"exists": False, "state": "absent", "error": None},
            "favicon": {"exists": False, "state": "absent", "error": "no favicon found"},
        },
        "icp": None,
        "errors": [],
        "asset_errors": [],
    }
    markdown = dossier_module.render_markdown(data)
    assert "首页 HTML 中未发现邮箱" not in markdown
    assert "首页 HTML 中未发现电话号码" not in markdown
    assert "首页 HTML 中未发现 ICP 备案号" not in markdown

    # 主页 200 且无主页抓取错误：才声明首页未发现
    data["website"]["basic"]["status_code"] = 200
    markdown = dossier_module.render_markdown(data)
    assert "website.contact.emails：首页 HTML 中未发现邮箱" in markdown
    assert "website.contact.phones：首页 HTML 中未发现电话号码" in markdown
    assert "website.icp：首页 HTML 中未发现 ICP 备案号" in markdown

    # 主页 200 但有主页抓取错误（fetch: ...）时同样不声明
    data["website"]["errors"] = ["fetch: ConnectionError: boom"]
    markdown = dossier_module.render_markdown(data)
    assert "首页 HTML 中未发现邮箱" not in markdown


# ---- 站点资产 unknown 对 dossier 的影响 ---------------------------------------


def test_dossier_asset_unknown_makes_website_partial(router, monkeypatch):
    router.add("https://demo.example.org", text="<html><title>X</title></html>")
    router.add("https://demo.example.org/robots.txt", status=403)
    router.add("https://demo.example.org/sitemap.xml", status=500)
    router.add("https://demo.example.org/sitemap_index.xml", status=503)
    for path in ("/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=503)
    router.add_handler(doh_handler())
    router.add_json(
        "http://ip-api.com/json/1.2.3.4",
        {"status": "success", "query": "1.2.3.4", "country": "United States", "as": "AS13335 CLOUDFLARENET"},
    )
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    data = dossier_module.collect_dossier("demo.example.org")

    website_dim = data["dimensions"]["website"]
    assert website_dim["status"] == "partial"
    assert "robots" in website_dim["reason"]
    assert "sitemap" in website_dim["reason"]
    assert "favicon" in website_dim["reason"]
    assert data["summary"]["partial"] == 1
    for name in ("dns", "whois", "ip", "tls"):
        assert data["dimensions"][name]["status"] == "ok"

    info = data["website"]
    for prefix in ("robots:", "sitemap:", "favicon:"):
        assert any(e.startswith(prefix) for e in info["asset_errors"])
        assert any(e.startswith(prefix) for e in info["errors"])

    markdown = dossier_module.render_markdown(data)
    assert "| website | PARTIAL | https://demo.example.org |" in markdown


def test_dossier_homepage_404_does_not_claim_no_contact_in_markdown(router, monkeypatch):
    router.add("https://demo.example.org", status=404, text="not found")
    router.add("https://demo.example.org/robots.txt", status=404)
    router.add("https://demo.example.org/sitemap.xml", status=404)
    router.add("https://demo.example.org/sitemap_index.xml", status=404)
    for path in ("/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=404)
    router.add_handler(doh_handler())
    router.add_json(
        "http://ip-api.com/json/1.2.3.4",
        {"status": "success", "query": "1.2.3.4", "country": "United States", "as": "AS13335 CLOUDFLARENET"},
    )
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    data = dossier_module.collect_dossier("demo.example.org")

    assert data["dimensions"]["website"]["status"] == "partial"
    assert "HTTP 404" in data["dimensions"]["website"]["reason"]
    markdown = dossier_module.render_markdown(data)
    unverified = markdown.split("## 未能确认", 1)[1].split("## 摘要", 1)[0]
    assert "首页 HTML 中未发现邮箱" not in unverified
    assert "首页 HTML 中未发现电话号码" not in unverified


# ---- B1-13 确定性风险/亮点/未知信号 + Markdown 小节 ------------------------------


def test_collect_dossier_includes_deterministic_signals(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")

    signals = data["signals"]
    assert set(signals) == {"risks", "highlights", "unknowns"}
    for bucket in signals.values():
        for item in bucket:
            assert set(item) == {
                "code", "severity", "dimension", "message", "basis", "confidence",
            }
            assert item["severity"] in {"high", "medium", "info"}
            assert item["confidence"] in {"high", "medium", "low"}
            assert item["basis"]
    highlight_codes = {item["code"] for item in signals["highlights"]}
    assert {
        "https_enabled", "icp_present", "technologies_detected",
        "spf_strict", "dmarc_enforced", "mail_security_strong", "tls_trusted",
    } <= highlight_codes
    assert "hsts_missing" in {item["code"] for item in signals["risks"]}
    assert data["signals"] == dossier_module.build_signals(data)


def test_signals_never_treat_errors_or_unknowns_as_negative():
    data = minimal_dossier()
    data["dimensions"]["dns"] = {
        "status": "error",
        "reason": "TXT: https://cloudflare-dns.com/dns-query: DNS status 2",
        "source": None,
    }
    data["dimensions"]["tls"] = {
        "status": "skipped", "reason": "enrich disabled", "source": None,
    }
    data["dns"] = {
        "errors": ["TXT: https://cloudflare-dns.com/dns-query: DNS status 2"],
        "spf": {"present": False, "valid": False, "issues": [], "lookup_count": 0},
        "dmarc": {
            "present": False,
            "checked": False,
            "error": "https://cloudflare-dns.com/dns-query: DNS status 2",
        },
        "mail_security": {
            "grade": "unknown",
            "confidence": "low",
            "scope": "public SPF/DMARC/MX records only",
            "signals": [],
            "unknowns": ["spf: TXT query failed or unavailable"],
        },
        "nxdomain": False,
        "mx": [],
    }

    signals = dossier_module.build_signals(data)
    risk_codes = {item["code"] for item in signals["risks"]}
    assert "spf_missing" not in risk_codes
    assert "dmarc_missing" not in risk_codes
    assert "mail_security_weak" not in risk_codes
    unknown_codes = {item["code"] for item in signals["unknowns"]}
    assert {
        "spf_unchecked", "dmarc_unchecked", "mail_security_unknown",
        "dns_unverified", "tls_unverified",
    } <= unknown_codes


def test_signals_cover_tls_and_mail_risks():
    data = minimal_dossier()
    data["dns"] = {
        "nxdomain": False,
        "errors": [],
        "spf": {
            "present": True,
            "record": "v=spf1 +all",
            "policy": "+all",
            "valid": True,
            "issues": ["permissive +all allows any host to send"],
            "lookup_count": 0,
            "records": ["v=spf1 +all"],
            "redirect": None,
        },
        "dmarc": {
            "present": True,
            "policy": "none",
            "checked": True,
            "issues": ["no rua tag (aggregate reports not requested)"],
            "record": "v=DMARC1; p=none",
            "error": None,
        },
        "mx": [{"priority": "0", "host": ".", "provider": "", "null_mx": True}],
        "mail_security": {
            "grade": "weak", "confidence": "high",
            "scope": "public SPF/DMARC/MX records only",
            "signals": [], "unknowns": [],
        },
    }
    data["tls"] = {
        "ok": True,
        "trusted": False,
        "is_expired": True,
        "expiry_bucket": "expired",
        "days_remaining": -5,
        "weak_protocol": True,
        "tls_version": "TLSv1",
        "not_yet_valid": True,
    }
    signals = dossier_module.build_signals(data)
    risks = {item["code"]: item for item in signals["risks"]}
    for code in (
        "tls_expired", "tls_untrusted", "tls_weak_protocol", "tls_not_yet_valid",
        "spf_permissive", "dmarc_policy_none", "dmarc_issues", "mail_security_weak",
        "null_mx",
    ):
        assert code in risks, code
    assert risks["tls_expired"]["severity"] == "high"
    assert risks["tls_expired"]["basis"] == "tls.is_expired"
    assert risks["spf_permissive"]["severity"] == "high"
    assert risks["spf_permissive"]["basis"] == "dns.spf.policy"
    assert risks["dmarc_policy_none"]["severity"] == "medium"
    assert risks["null_mx"]["severity"] == "info"


def test_signals_website_risks_from_final_url_and_fetch():
    data = minimal_dossier()
    data["website"] = {
        "basic": {"url": "http://plain.example", "final_url": "http://plain.example",
                  "status_code": 200},
        "fetch": {"ok": True, "final_url": "http://plain.example", "insecure": True},
        "security_headers": {
            "hsts": {"present": False, "value": ""},
            "csp": {"present": False, "value": ""},
        },
        "assets": {"robots": {"disallow_all": True}},
        "contact": {},
        "icp": None,
        "errors": [],
    }
    signals = dossier_module.build_signals(data)
    risks = {item["code"]: item for item in signals["risks"]}
    assert risks["no_https"]["severity"] == "medium"
    assert risks["no_https"]["basis"] == "website.basic.final_url"
    assert risks["fetch_insecure"]["basis"] == "website.fetch.insecure"
    assert risks["robots_disallow_all"]["severity"] == "info"
    # http 站点不报 hsts_missing（只针对 https）
    assert "hsts_missing" not in risks
    assert "https_enabled" not in {item["code"] for item in signals["highlights"]}


def test_signals_tls_expiry_buckets_and_nxdomain():
    data = minimal_dossier()
    data["dns"] = {"nxdomain": True, "errors": []}
    data["tls"] = {
        "ok": True, "trusted": True, "is_expired": False,
        "expiry_bucket": "warning", "days_remaining": 12,
        "tls_version": "TLSv1.3", "weak_protocol": False,
    }
    signals = dossier_module.build_signals(data)
    risks = {item["code"]: item for item in signals["risks"]}
    assert risks["domain_nxdomain"]["severity"] == "high"
    assert risks["domain_nxdomain"]["basis"] == "dns.nxdomain"
    assert risks["tls_expiring_soon"]["severity"] == "medium"
    assert risks["tls_expiring_soon"]["basis"] == "tls.expiry_bucket"
    assert "tls_expiring_critical" not in risks
    highlights = {item["code"] for item in signals["highlights"]}
    assert "tls_trusted" in highlights
    assert "tls_modern_protocol" in highlights

    critical = dict(data)
    critical["tls"] = dict(data["tls"], expiry_bucket="critical", days_remaining=3)
    critical["dns"] = {"nxdomain": False, "errors": []}
    critical_signals = dossier_module.build_signals(critical)
    critical_risks = {item["code"]: item for item in critical_signals["risks"]}
    assert critical_risks["tls_expiring_critical"]["severity"] == "high"


def test_markdown_has_signals_section_sorted_and_escaped(router, demo_html, monkeypatch):
    wire_ok_site(router, demo_html, monkeypatch)
    data = dossier_module.collect_dossier("demo.example.org")

    markdown = dossier_module.render_markdown(data)
    assert "## 风险与信号" in markdown
    assert "| 级别 | 类型 | 维度 | 信号 | 说明 | 依据 |" in markdown
    section = markdown.split("## 风险与信号", 1)[1].split("## 未能确认", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("| ") and "---" not in line]
    assert rows[0].startswith("| 级别 | 类型")
    rank = {"高": 0, "中": 1, "提示": 2}
    severities = [rank[row.split("|")[1].strip()] for row in rows[1:]]
    assert severities == sorted(severities)
    assert "`tls.trusted`" in section
    assert "`dns.spf.policy`" in section
    assert "- 风险与信号：风险 " in markdown
    # 同一份数据渲染稳定
    assert markdown == dossier_module.render_markdown(data)

    english = dossier_module.render_markdown(data, lang="en")
    assert "## Risks and signals" in english
    assert "| Severity | Type | Dimension | Code | Message | Basis |" in english
    assert "风险与信号" not in english
    assert "- Signals: " in english
    assert "已确认事实" not in english


def test_markdown_signals_escape_untrusted_values():
    data = minimal_dossier()
    data["website"] = {
        "basic": {"url": "https://x.example", "final_url": "https://x.example",
                  "status_code": 200},
        "fetch": {"ok": True, "final_url": "https://x.example", "insecure": False},
        "security_headers": {
            "hsts": {"present": True, "value": "max-age=1"},
            "csp": {"present": False, "value": ""},
        },
        "assets": {"robots": {"disallow_all": False}},
        "fingerprint": {"cdn": None, "technologies": []},
        "icp": {"number": "<script>alert(1)</script> | 京ICP备1号", "kind": "icp"},
        "contact": {},
        "errors": [],
    }
    markdown = dossier_module.render_markdown(data)
    section = markdown.split("## 风险与信号", 1)[1].split("## 未能确认", 1)[0]
    assert "<script>" not in section
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in section
    row = next(line for line in section.splitlines() if "icp_present" in line)
    assert row.replace("\\|", "").count("|") == 7


def test_dossier_falls_back_to_aaaa_ip_when_no_a(router, monkeypatch):
    def doh(url, params):
        if "dns-query" not in url and "dns.google" not in url:
            return None
        rtype = params.get("type")
        answers = [{"data": "2606:4700:4700::4444"}] if rtype == "AAAA" else []
        return FakeResponse(200, json.dumps({"Status": 0, "Answer": answers}))

    router.add_handler(doh)
    router.add_json(
        "http://ip-api.com/json/2606:4700:4700::4444",
        {"status": "success", "query": "2606:4700:4700::4444",
         "country": "United States", "countryCode": "US"},
    )
    monkeypatch.setattr(whois_module, "collect_whois", fake_whois)
    monkeypatch.setattr(tls_module, "collect_tls", fake_tls)

    def boom(target, enrich=True):
        raise RuntimeError("homepage parser exploded")

    monkeypatch.setattr(website_module, "collect_website", boom)
    data = dossier_module.collect_dossier("v6only.example")
    assert data["dimensions"]["ip"]["status"] == "ok"
    assert data["ip"]["ip"] == "2606:4700:4700::4444"
    assert data["ip"]["version"] == 6
    assert data["ip"]["country"] == "United States"
    assert data["ip"]["country_code"] == "US"
    codes = {item["code"] for item in data["signals"]["unknowns"]}
    assert "website_unverified" in codes
