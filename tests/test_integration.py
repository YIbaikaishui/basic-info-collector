"""真实联网的集成测试。

默认**全部跳过**：``pytest.ini`` 里注册了 ``integration`` 标记，并且
``addopts`` 用 ``-m "not integration"`` 排除。要跑联网测试需显式指定::

    python -m pytest -m integration

这些测试断言的是"链路通 + 结构对"，不锁定具体的 DNS 值、证书签发者或
IP 归属——那些会随时间和网络环境变化，锁死只会制造 flaky 测试。
"""

from __future__ import annotations

import pytest

import cli
from core import dns, http, ipgeo, probe, tls as tls_module, website

pytestmark = pytest.mark.integration


# ---- 网络可达性 --------------------------------------------------------------


def test_http_reaches_example_com():
    result = http.fetch("https://example.com", timeout=15)
    assert result.ok, f"example.com unreachable: {result.error}"
    assert "example" in result.text.lower()


# ---- DNS -------------------------------------------------------------------


def test_dns_returns_a_record_for_example_com():
    info = dns.collect_dns("example.com")
    assert info["errors"] == []
    assert info["records"]["A"], "example.com should resolve to at least one A record"
    assert info["record_counts"]["A"] == len(info["records"]["A"])


def test_dns_spf_structure_for_gmail_com():
    """gmail.com 一定有 SPF；只验结构，不锁具体策略。"""
    info = dns.collect_dns("gmail.com")
    assert info["spf"]["present"] is True
    assert isinstance(info["spf"]["includes"], list)


# ---- IP 归属 ---------------------------------------------------------------


def test_ip_lookup_for_a_public_ip():
    data = ipgeo.collect_ip("1.1.1.1")
    if data["error"]:
        pytest.skip(f"geo provider unavailable from this network: {data['error']}")
    assert data["is_private"] is False
    assert data["country"] == "Australia" or data["country_code"] == "AU"


def test_ip_lookup_private_is_local_only():
    data = ipgeo.collect_ip("10.1.2.3")
    assert data["is_private"] is True
    assert data["source"] is None  # 私有地址不发请求


# ---- TLS -------------------------------------------------------------------


def test_tls_certificate_for_github():
    info = tls_module.collect_tls("github.com", timeout=15)
    if not info["ok"]:
        pytest.skip(f"tls handshake unavailable from this network: {info['error']}")
    assert info["san"], "github.com cert should have SAN entries"
    assert info["days_remaining"] is not None
    assert info["issuer_org"] or info["issuer"]


# ---- 账号存在性探测 ----------------------------------------------------------


def test_probe_github_octocat_exists():
    result = probe.probe_account("github", "octocat")
    if result.get("error"):
        pytest.skip(f"github api unavailable: {result['error']}")
    assert result["checked"] is True
    assert result["exists"] is True
    assert result["profile_url"] == "https://github.com/octocat"


def test_probe_unknown_github_account_does_not_exist():
    result = probe.probe_account("github", "definitely-not-a-real-user-9f3a2c")
    if result.get("error"):
        pytest.skip(f"github api unavailable: {result['error']}")
    assert result["exists"] is False


# ---- 端到端 CLI ------------------------------------------------------------


def test_cli_collect_website_example_com_end_to_end(capsys, monkeypatch):
    """真实跑一遍完整 CLI，确认 {status, command, data} 顶层结构。"""
    monkeypatch.setattr(cli, "emit", lambda output: print(__import__("json").dumps(output)) or 0)
    code = cli.main(["collect", "website", "example.com"])
    assert code == 0
    captured = capsys.readouterr().out
    assert '"status": "success"' in captured
    assert '"command": "collect website"' in captured
