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
    # DNS 只查一轮：6 类记录 + 1 条 DMARC = 7 次 DoH
    doh_calls = [url for url in router.calls if "dns-query" in url or "dns.google" in url]
    assert len(doh_calls) == 7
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
    # 只补查 DKIM selector（4 次），不重跑整轮 DNS
    doh_calls = [url for url in router.calls if "dns-query" in url or "dns.google" in url]
    assert len(doh_calls) == 7 + 4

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

    assert "# Due Diligence Report: demo.example.org" in markdown
    # 维度状态表
    assert "| Dimension | Status | Source | Reason |" in markdown
    assert "| website | OK | https://demo.example.org | - |" in markdown
    assert "| dns | OK | https://cloudflare-dns.com/dns-query | - |" in markdown
    assert "| whois | OK | whois | - |" in markdown
    assert "| ip | OK | ip-api | - |" in markdown
    assert "| tls | OK | tls | - |" in markdown
    # 已确认事实 + 字段来源路径
    assert "## Confirmed facts" in markdown
    assert "| website | basic.title | 示例科技 - 企业官网 | `website.basic.title` |" in markdown
    assert "`dns.records.A`" in markdown
    assert "`whois.registrar`" in markdown
    assert "`ip.asn`" in markdown
    assert "`tls.issuer`" in markdown
    # 推断分栏
    assert "## Inferences" in markdown
    assert "Email provider inferred from MX records: Google Workspace" in markdown
    assert "DNS host inferred from NS records: Cloudflare" in markdown
    # 未能确认小节
    assert "## 未能确认 / Unverified" in markdown
    assert "whois.emails: not returned by the registry" in markdown
    # 页脚计数
    assert "## Summary" in markdown
    assert "Dimensions: 5 total - 5 ok, 0 partial, 0 error, 0 skipped" in markdown
    assert "Confirmed facts: " in markdown
    assert "Inferences: " in markdown
    assert "Unverified items: " in markdown
    assert "Collection errors: 0" in markdown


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
    assert payload == {"status": "error", "message": "dossier requires a domain"}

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
    assert "# Due Diligence Report: demo.example.org" in stdout
    assert "| Dimension | Status | Source | Reason |" in stdout
    assert "未能确认 / Unverified" in stdout
    assert "Dimensions: 5 total - 5 ok" in stdout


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
    assert "failed to save report" in payload["message"]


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
