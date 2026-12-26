"""doctor 自检的离线测试。

覆盖：离线检查不联网、JSON 契约、单探针异常隔离、密钥脱敏、恒 exit 0、--compact。
"""

from __future__ import annotations

import json

import cli
from core import doctor as doctor_module


class _FakeWhoisSocket:
    def __init__(self, reply=b"domain: COM\r\n"):
        self.reply = reply
        self.sent = b""

    def settimeout(self, value):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        return self.reply

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_whois_socket(reply=b"domain: COM\r\n"):
    def create_connection(address, timeout=None):
        assert address == ("whois.verisign-grs.com", 43)
        return _FakeWhoisSocket(reply)

    return create_connection


def _ok_tls_result():
    return {
        "host": "example.com",
        "ok": True,
        "trusted": True,
        "issuer": "DigiCert",
        "issuer_org": "DigiCert Inc",
        "subject": "example.com",
        "san": ["example.com"],
        "san_count": 1,
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
        "days_remaining": 200,
        "is_expired": False,
        "error": None,
    }


# ---- 离线检查 ----------------------------------------------------------------


def test_offline_doctor_makes_no_network_calls(router):
    data = doctor_module.run_doctor(probe=False)
    assert router.calls == []
    assert data["probe"] is False
    by_name = {check["name"]: check for check in data["checks"]}
    for name in ("python", "requests", "python-whois", "ssl", "socket"):
        assert by_name[name]["status"] == "ok", by_name[name]
        assert by_name[name]["group"] == "offline"
        assert by_name[name]["detail"]
    # 探针检查不执行，状态为 off
    for name in ("doh", "ip_geo", "whois_43", "tls"):
        assert by_name[name]["group"] == "probe"
        assert by_name[name]["status"] == "off"
    assert data["summary"]["error"] == 0
    assert data["summary"]["off"] == 4
    assert data["overall"] == "ok"


def test_optional_cryptography_missing_is_off_not_error(monkeypatch):
    real_import = __import__

    def fake_import(name, *args, **kwargs):
        if name == "cryptography":
            raise ImportError("not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", fake_import)
    status, detail = doctor_module.check_cryptography()
    assert status == "off"
    assert "optional" in detail


# ---- 探针 --------------------------------------------------------------------


def test_probe_all_ok(monkeypatch, router):
    router.add_json(
        "https://cloudflare-dns.com/dns-query",
        {"Status": 0, "Answer": [{"data": "93.184.216.34"}]},
    )
    router.add_json(
        "http://ip-api.com/json/1.1.1.1",
        {"status": "success", "query": "1.1.1.1", "country": "Australia"},
    )
    monkeypatch.setattr(doctor_module.socket, "create_connection", _fake_whois_socket())
    monkeypatch.setattr(
        doctor_module.tls_module, "collect_tls", lambda host, timeout=5.0: _ok_tls_result()
    )

    data = doctor_module.run_doctor(probe=True)
    by_name = {check["name"]: check for check in data["checks"]}
    assert by_name["doh"]["status"] == "ok"
    assert "cloudflare-dns.com" in by_name["doh"]["detail"]
    assert by_name["ip_geo"]["status"] == "ok"
    assert by_name["whois_43"]["status"] == "ok"
    assert by_name["tls"]["status"] == "ok"
    assert data["summary"]["error"] == 0
    assert data["summary"]["off"] == 0
    assert data["overall"] == "ok"


def test_probe_degrades_when_only_fallback_answers(monkeypatch, router):
    # 不注册 Cloudflare 与 ip-api 路由：请求失败后应由备用端点顶上
    router.add_json(
        "https://dns.google/resolve",
        {"Status": 0, "Answer": [{"data": "93.184.216.34"}]},
    )
    router.add_json(
        "https://ipinfo.io/1.1.1.1/json",
        {"ip": "1.1.1.1", "country": "AU", "org": "AS13335 Cloudflare"},
    )
    monkeypatch.setattr(doctor_module.socket, "create_connection", _fake_whois_socket())
    monkeypatch.setattr(
        doctor_module.tls_module, "collect_tls", lambda host, timeout=5.0: _ok_tls_result()
    )

    data = doctor_module.run_doctor(probe=True)
    by_name = {check["name"]: check for check in data["checks"]}
    assert by_name["doh"]["status"] == "degraded"
    assert "fallback" in by_name["doh"]["detail"]
    assert by_name["ip_geo"]["status"] == "degraded"
    assert "ipinfo" in by_name["ip_geo"]["detail"]
    assert data["overall"] == "degraded"


def test_probe_tls_untrusted_is_degraded(monkeypatch, router):
    router.add_json(
        "https://cloudflare-dns.com/dns-query",
        {"Status": 0, "Answer": [{"data": "93.184.216.34"}]},
    )
    untrusted = _ok_tls_result()
    untrusted["trusted"] = False
    untrusted["verification_error"] = "certificate not trusted: self signed"
    monkeypatch.setattr(
        doctor_module.tls_module, "collect_tls", lambda host, timeout=5.0: untrusted
    )
    status, detail = doctor_module.probe_tls()
    assert status == "degraded"
    assert "self signed" in detail


# ---- 异常隔离 / 密钥脱敏 / 恒 exit 0 -----------------------------------------


def test_single_probe_exception_is_isolated(monkeypatch):
    def boom():
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(
        doctor_module,
        "PROBE_CHECKS",
        (("boom", boom), ("fine", lambda: ("ok", "still works"))),
    )
    data = doctor_module.run_doctor(probe=True)
    by_name = {check["name"]: check for check in data["checks"]}
    assert by_name["boom"]["status"] == "error"
    assert "probe exploded" in by_name["boom"]["detail"]
    assert by_name["fine"]["status"] == "ok"
    assert data["overall"] == "error"
    # 离线检查不受影响
    assert by_name["python"]["status"] == "ok"


def test_secrets_never_leak_into_report(monkeypatch):
    secret = "-".join(["tok", "9f3a7c1e2b", "xyz"])
    pw = "pw-fake-fc53fcbe-7a2e"
    monkeypatch.setenv("DEMO_API_TOKEN", secret)
    monkeypatch.setenv("SOME_PASSWORD", pw)

    offline = json.dumps(doctor_module.run_doctor(probe=False), ensure_ascii=False)
    assert secret not in offline
    assert pw not in offline

    def leaky():
        raise RuntimeError(f"upstream rejected token {secret}")

    def leaky_detail():
        return "error", f"request used {pw} and token {secret}"

    monkeypatch.setattr(
        doctor_module,
        "PROBE_CHECKS",
        (("leaky_exc", leaky), ("leaky_detail", leaky_detail)),
    )
    text = json.dumps(doctor_module.run_doctor(probe=True), ensure_ascii=False)
    assert secret not in text
    assert pw not in text
    assert "***" in text


def test_doctor_cli_contract_and_exit_zero(monkeypatch, capsys):
    code = cli.main(["doctor"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"status", "command", "data"}
    assert payload["status"] == "success"
    assert payload["command"] == "doctor"
    assert payload["data"]["probe"] is False
    assert isinstance(payload["data"]["checks"], list)


def test_doctor_cli_json_flag_keeps_contract(capsys):
    code = cli.main(["doctor", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "success"
    assert payload["command"] == "doctor"
    assert "checks" in payload["data"]


def test_doctor_cli_exits_zero_even_when_checks_fail(monkeypatch, capsys):
    def boom():
        raise RuntimeError("everything is on fire")

    monkeypatch.setattr(doctor_module, "OFFLINE_CHECKS", (("boom", boom),))
    monkeypatch.setattr(doctor_module, "PROBE_CHECKS", ())
    code = cli.main(["doctor"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "success"
    assert payload["data"]["overall"] == "error"
    assert payload["data"]["checks"][0]["status"] == "error"


def test_doctor_cli_exits_zero_when_run_doctor_itself_raises(monkeypatch, capsys):
    def explode(probe=False):
        raise RuntimeError("report generator crashed")

    monkeypatch.setattr(doctor_module, "run_doctor", explode)
    code = cli.main(["doctor"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "success"
    assert payload["command"] == "doctor"
    assert payload["data"]["overall"] == "error"


def test_doctor_compact_is_single_line_json(capsys):
    code = cli.main(["doctor", "--compact"])
    assert code == 0
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["command"] == "doctor"


# ---- B1-8 / B1-9 探针细节 ----------------------------------------------------


def test_probe_doh_servfail_detail_has_dns_status_not_http_200(router):
    router.add_json(
        "https://cloudflare-dns.com/dns-query",
        {"Status": 2, "Comment": "SERVFAIL"},
    )
    router.add_json(
        "https://dns.google/resolve",
        {"Status": 0, "Answer": [{"data": "93.184.216.34"}]},
    )
    status, detail = doctor_module.probe_doh()
    assert status == "degraded"
    assert "DNS status 2" in detail
    assert "HTTP 200" not in detail
    assert "fallback" in detail


def test_probe_doh_all_servfail_reports_dns_status(router):
    router.add_json(
        "https://cloudflare-dns.com/dns-query",
        {"Status": 5, "Comment": "REFUSED"},
    )
    router.add_json("https://dns.google/resolve", {"Status": 2})
    status, detail = doctor_module.probe_doh()
    assert status == "error"
    assert "DNS status 5" in detail
    assert "DNS status 2" in detail
    assert "HTTP 200" not in detail


def test_probe_doh_non_json_200_not_reported_as_bare_http_200(router):
    router.add("https://cloudflare-dns.com/dns-query", text="<html>oops</html>")
    router.add("https://dns.google/resolve", text="<html>oops</html>")
    status, detail = doctor_module.probe_doh()
    assert status == "error"
    assert "non-JSON" in detail
    assert "DNS status" not in detail


def test_probe_tls_reports_version_and_expiry_bucket(monkeypatch, router):
    result = _ok_tls_result()
    result["tls_version"] = "TLSv1.3"
    result["expiry_bucket"] = "ok"
    result["weak_protocol"] = False
    monkeypatch.setattr(
        doctor_module.tls_module, "collect_tls", lambda host, timeout=5.0: result
    )
    status, detail = doctor_module.probe_tls()
    assert status == "ok"
    assert "tls=TLSv1.3" in detail
    assert "expiry_bucket=ok" in detail


def test_probe_tls_weak_protocol_is_degraded(monkeypatch):
    result = _ok_tls_result()
    result["tls_version"] = "TLSv1"
    result["weak_protocol"] = True
    monkeypatch.setattr(
        doctor_module.tls_module, "collect_tls", lambda host, timeout=5.0: result
    )
    status, detail = doctor_module.probe_tls()
    assert status == "degraded"
    assert "weak protocol" in detail
    assert "TLSv1" in detail
