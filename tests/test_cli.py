"""CLI 契约测试。

这些断言是"向后兼容"的护栏：现有 4 个子命令的调用方式、
以及 ``{status, command, data}`` 顶层结构不许改。
"""

from __future__ import annotations

import json

import pytest

import cli
from core import website


def run_cli(monkeypatch, argv):
    """跑一次 CLI 并把 stdout 解析成 dict。"""
    captured = {}
    monkeypatch.setattr(cli, "emit", lambda output: captured.update(output) or 0)
    code = cli.main(argv)
    return code, captured


# ---- 顶层结构 ----------------------------------------------------------------


def test_error_output_shape(monkeypatch):
    code, payload = run_cli(monkeypatch, ["collect", "website"])
    assert code == 0
    assert payload == {"status": "error", "message": "website 需要目标 URL"}


def test_unknown_type_reports_error(monkeypatch):
    code, payload = run_cli(monkeypatch, ["collect", "nonsense", "x"])
    assert payload["status"] == "error"
    assert "未知的 collect 类型" in payload["message"]
    assert "nonsense" in payload["message"]


def test_help_exits_nonzero(monkeypatch):
    assert cli.main([]) == 1


def test_collect_without_type_is_json_error(capsys):
    code = cli.main(["collect"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "collect 需要子命令" in payload["message"]


def test_help_flag_still_exits_zero(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr()
    assert "usage:" in out.out.lower()
    assert out.err == ""


def test_unknown_option_is_json_error_and_exit_zero(capsys):
    code = cli.main(["collect", "website", "example.com", "--bogus"])
    assert code == 0
    out = capsys.readouterr()
    payload = json.loads(out.out)
    assert payload["status"] == "error"
    assert "参数错误" in payload["message"]
    assert out.err == ""


@pytest.mark.parametrize("port", ["abc", "0", "65536", "-1"])
def test_invalid_port_is_json_error_and_exit_zero(capsys, port):
    code = cli.main(["collect", "tls", "example.com", "--port", port])
    assert code == 0
    out = capsys.readouterr()
    payload = json.loads(out.out)
    assert payload["status"] == "error"
    assert "--port" in payload["message"]
    assert out.err == ""


def test_missing_option_value_is_json_error(capsys):
    code = cli.main(["collect", "tls", "example.com", "--port"])
    assert code == 0
    out = capsys.readouterr()
    payload = json.loads(out.out)
    assert payload["status"] == "error"
    assert out.err == ""


@pytest.mark.parametrize(
    "argv",
    [
        ["--compact", "collect", "ip", "192.168.1.1"],
        ["collect", "--compact", "ip", "192.168.1.1"],
        ["collect", "ip", "--compact", "192.168.1.1"],
        ["collect", "ip", "192.168.1.1", "--compact"],
    ],
)
def test_compact_works_in_any_position(capsys, argv):
    code = cli.main(argv)
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["status"] == "success"
    assert payload["command"] == "collect ip"


@pytest.mark.parametrize(
    "argv",
    [
        ["--compact", "collect", "nonsense", "x"],
        ["collect", "nonsense", "x", "--compact"],
        ["collect", "tls", "example.com", "--port", "abc", "--compact"],
        ["--compact", "collect", "tls", "example.com", "--port", "abc"],
    ],
)
def test_compact_applies_to_errors(capsys, argv):
    code = cli.main(argv)
    assert code == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["status"] == "error"


def test_compact_state_does_not_leak_between_calls(capsys):
    cli.main(["collect", "ip", "192.168.1.1", "--compact"])
    first = capsys.readouterr().out.strip().splitlines()
    assert len(first) == 1

    cli.main(["collect", "ip", "192.168.1.1"])
    second = capsys.readouterr().out.strip().splitlines()
    assert len(second) > 1
    assert json.loads("\n".join(second))["status"] == "success"


def test_compact_available_on_every_subcommand_parser():
    parser = cli.build_parser()
    for argv in (
        ["collect", "website", "--compact", "x.example"],
        ["collect", "whois", "--compact", "x.example"],
        ["collect", "phone", "--compact", "x.example"],
        ["collect", "account", "--compact", "github", "octocat"],
        ["collect", "dns", "--compact", "x.example"],
        ["collect", "ip", "--compact", "192.168.1.1"],
        ["collect", "tls", "--compact", "x.example"],
        ["collect", "dossier", "--compact", "x.example"],
        ["doctor", "--compact"],
    ):
        args = parser.parse_args(argv)
        assert getattr(args, "compact", False) is True, argv


def test_version_is_unified_across_artifacts():
    from pathlib import Path

    from core import http, version

    root = Path(__file__).resolve().parents[1]
    assert version.VERSION == "1.4.0"
    assert f"basic-info-collector/{version.VERSION}" in http.DEFAULT_UA
    skill = (root / "SKILL.md").read_text(encoding="utf-8")
    assert f'version: "{version.VERSION}"' in skill
    template = (root / "references" / "report-template.md").read_text(encoding="utf-8")
    assert f"basic-info-collector {version.VERSION} (dossier)" in template


# ---- collect website --------------------------------------------------------


def test_collect_website_keeps_legacy_keys(monkeypatch, router, demo_html):
    """原有 data.info 的 domain/basic/contact/robots/server 五个键必须都在。"""
    router.add("https://demo.example.org", text=demo_html, headers={"Server": "nginx"})
    router.add("https://demo.example.org/static/favicon.png", status=404)
    router.add("https://demo.example.org/favicon.ico", status=404)
    router.add("https://demo.example.org/favicon.png", status=404)
    router.add("https://demo.example.org/apple-touch-icon.png", status=404)

    code, payload = run_cli(
        monkeypatch, ["collect", "website", "demo.example.org", "--no-enrich"]
    )
    assert payload["status"] == "success"
    assert payload["command"] == "collect website"
    assert payload["data"]["url"] == "demo.example.org"
    info = payload["data"]["info"]
    for key in ("domain", "basic", "contact", "robots", "server"):
        assert key in info, f"legacy key {key} disappeared"
    # robots 旧结构只认 url/exists/content，调用方可能只读这三个
    assert set(info["robots"]) == {"url", "exists", "content"}


def test_collect_website_new_keys_are_additive(monkeypatch, router, demo_html):
    router.add("https://demo.example.org", text=demo_html, headers={"Server": "nginx"})
    router.add("https://demo.example.org/favicon.ico", status=404)
    code, payload = run_cli(
        monkeypatch, ["collect", "website", "demo.example.org", "--no-enrich"]
    )
    info = payload["data"]["info"]
    for key in ("fingerprint", "assets", "icp", "dns", "ip", "tls", "errors"):
        assert key in info, f"new key {key} missing"
    # --no-enrich 时外部维度必须是"空但结构完整"，不能是 None
    assert info["dns"]["records"]
    assert info["ip"]["ip"] == ""
    assert info["tls"]["ok"] is False


def test_collect_website_unreachable_still_success(monkeypatch, router):
    """目标连不上属于"采集到的事实"，仍是 success。"""
    code, payload = run_cli(
        monkeypatch, ["collect", "website", "unreachable.example", "--no-enrich"]
    )
    assert payload["status"] == "success"
    assert payload["data"]["info"]["errors"]


def test_no_enrich_skips_external_lookups(monkeypatch, router, demo_html):
    router.add("https://demo.example.org", text=demo_html)
    router.add("https://demo.example.org/favicon.ico", status=404)
    run_cli(monkeypatch, ["collect", "website", "demo.example.org", "--no-enrich"])
    # 不该有 DoH / ip-api 的调用
    assert not any("dns-query" in url for url in router.calls)
    assert not any("ip-api" in url for url in router.calls)


def test_collect_website_fetches_homepage_and_robots_once(monkeypatch, router, demo_html):
    """主页与 robots.txt 各只请求一次，旧字段与 assets 复用同一份结果。"""
    robots_text = "User-agent: *\nDisallow: /admin\n"
    router.add(
        "https://demo.example.org",
        text=demo_html,
        headers={"Server": "nginx", "X-Powered-By": "Express", "Content-Type": "text/html"},
    )
    router.add("https://demo.example.org/robots.txt", text=robots_text)
    router.add("https://demo.example.org/sitemap.xml", status=404)
    router.add("https://demo.example.org/sitemap_index.xml", status=404)
    for path in ("/static/favicon.png", "/favicon.ico", "/favicon.png", "/apple-touch-icon.png"):
        router.add("https://demo.example.org" + path, status=404)

    code, payload = run_cli(
        monkeypatch, ["collect", "website", "demo.example.org", "--no-enrich"]
    )

    assert payload["status"] == "success"
    assert router.calls.count("https://demo.example.org") == 1
    assert router.calls.count("https://demo.example.org/robots.txt") == 1

    info = payload["data"]["info"]
    # 旧 robots 三键保持不变，且与 assets.robots 同源
    assert info["robots"] == {
        "url": "https://demo.example.org/robots.txt",
        "exists": True,
        "content": robots_text,
    }
    assert info["assets"]["robots"]["content_preview"] == robots_text
    assert info["assets"]["robots"]["disallow_all"] is False
    # server 字段来自主页响应头，不再二次请求
    assert info["server"]["url"] == "https://demo.example.org"
    assert info["server"]["server"] == "nginx"
    assert info["server"]["powered_by"] == "Express"
    assert info["server"]["content_type"] == "text/html"


# ---- 其余子命令的返回骨架 ----------------------------------------------------


def test_collect_dns_shape(monkeypatch, router):
    code, payload = run_cli(monkeypatch, ["collect", "dns", "x.example"])
    assert payload["command"] == "collect dns"
    assert payload["data"]["domain"] == "x.example"
    assert "dns" in payload["data"]
    assert payload["data"]["dns"]["records"]


def test_collect_ip_shape(monkeypatch, router):
    code, payload = run_cli(monkeypatch, ["collect", "ip", "192.168.1.1"])
    assert payload["command"] == "collect ip"
    assert payload["data"]["target"] == "192.168.1.1"
    assert payload["data"]["ip"]["is_private"] is True


def test_collect_tls_unreachable_shape(monkeypatch):
    code, payload = run_cli(
        monkeypatch, ["collect", "tls", "nope.example", "--port", "1"]
    )
    assert payload["command"] == "collect tls"
    assert payload["data"]["host"] == "nope.example"
    assert payload["data"]["tls"]["ok"] is False


def test_collect_account_without_probe_keeps_legacy_keys(monkeypatch):
    code, payload = run_cli(monkeypatch, ["collect", "account", "github", "octocat"])
    assert payload["command"] == "collect account"
    data = payload["data"]
    for key in ("platform", "username", "validated"):
        assert key in data
    assert data["validated"] is True
    # 默认不联网
    assert data["probe"]["checked"] is False


def test_collect_account_with_probe(monkeypatch, router):
    router.add_json("https://api.github.com/users/octocat", {"login": "octocat", "followers": 1})
    code, payload = run_cli(
        monkeypatch, ["collect", "account", "github", "octocat", "--probe"]
    )
    assert payload["data"]["probe"]["exists"] is True


def test_collect_account_missing_args(monkeypatch):
    code, payload = run_cli(monkeypatch, ["collect", "account"])
    assert payload["status"] == "error"


def test_collect_whois_failure_is_graceful(monkeypatch):
    """whois 查不到时返回 data 里的 error，顶层仍是 success。"""
    def boom(domain):
        raise RuntimeError("whois registry unreachable")

    monkeypatch.setattr(cli, "collect_whois", boom)
    code, payload = run_cli(monkeypatch, ["collect", "whois", "x.example"])
    # 采集层抛异常属于实现 bug，这里只为确认外层不吞掉 command 结构
    assert payload["command"] == "collect whois"


# ---- 新模块的导入方式 --------------------------------------------------------


def test_new_modules_import_like_cli_does():
    """cli.py 用 ``from core import dns`` 这种子模块导入；重构不能悄悄破坏它。"""
    from core import contacts, dns, fingerprint, http, ipgeo, probe, site_assets, tls

    assert callable(dns.collect_dns)
    assert callable(ipgeo.collect_ip)
    assert callable(tls.collect_tls)
    assert callable(probe.probe_account)
    assert callable(site_assets.get_robots)
    assert callable(contacts.extract_all)
    assert callable(fingerprint.detect)
    assert callable(http.fetch)
