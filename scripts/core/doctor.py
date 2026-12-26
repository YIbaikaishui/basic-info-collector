"""
运行环境与外部数据源自检（doctor）

分两层：
- 默认离线：只检查 Python 版本、依赖库（requests / python-whois）与标准库能力，
  不发任何网络请求；
- ``probe=True``：限时实测 DoH、IP 归属（ip-api / ipinfo 兜底）、WHOIS 43 端口、TLS。

纪律：
- 单项检查抛异常只影响该项，结果为 ``error``，不拖垮整份报告；
- 状态只有四种：``ok`` / ``degraded`` / ``off`` / ``error``；
- 输出前对 detail 做环境变量密钥脱敏，绝不回显任何密钥值；
- 报告本身永远可生成，CLI 恒以 exit 0 结束。
"""

from __future__ import annotations

import os
import platform
import re
import socket
import ssl
import sys
from typing import Any, Callable, Dict, List, Tuple

from . import dns as dns_module
from . import ipgeo, tls as tls_module
from .http import fetch_json

STATUSES = ("ok", "degraded", "off", "error")
PROBE_TIMEOUT = 5.0

# 环境变量名里出现这些词就视为密钥，值不得出现在任何输出里
_SECRET_KEY_RE = re.compile(
    r"(KEY|TOKEN|SECRET|PASS|PWD|AUTH|CREDENTIAL|COOKIE)", re.IGNORECASE
)
_MAX_DETAIL = 240


def redact(text: str) -> str:
    """把文本里出现的敏感环境变量值替换成 ``***``。"""
    out = str(text)
    for key, value in os.environ.items():
        if len(value) >= 6 and _SECRET_KEY_RE.search(key):
            out = out.replace(value, "***")
    return out


def _dist_version(name: str) -> str:
    try:
        from importlib import metadata

        return metadata.version(name)
    except Exception:  # noqa: BLE001 - 元数据缺失不影响检查结论
        return ""


# ---- 离线检查 ----------------------------------------------------------------


def check_python() -> Tuple[str, str]:
    version = platform.python_version()
    if sys.version_info >= (3, 8):
        return "ok", f"Python {version}"
    return "error", f"Python {version} is below the required 3.8"


def check_requests() -> Tuple[str, str]:
    try:
        import requests
    except Exception as exc:  # noqa: BLE001
        return "error", f"requests is not importable: {exc}"
    return "ok", f"requests {getattr(requests, '__version__', 'unknown')}"


def check_python_whois() -> Tuple[str, str]:
    try:
        import whois  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return "error", f"python-whois is not importable: {exc}"
    version = _dist_version("python-whois") or getattr(whois, "__version__", "") or "unknown"
    return "ok", f"python-whois {version}"


def check_ssl() -> Tuple[str, str]:
    try:
        return "ok", ssl.OPENSSL_VERSION
    except Exception as exc:  # noqa: BLE001
        return "error", f"ssl unavailable: {exc}"


def check_socket() -> Tuple[str, str]:
    try:
        socket.getaddrinfo  # noqa: B018 - 只确认标准库可用
        return "ok", "stdlib socket available"
    except Exception as exc:  # noqa: BLE001
        return "error", f"socket unavailable: {exc}"


def check_cryptography() -> Tuple[str, str]:
    """可选依赖：没有它也能采集证书，只是无法解析未通过校验的裸 DER。"""
    try:
        import cryptography
    except Exception:  # noqa: BLE001
        return (
            "off",
            "optional: not installed; untrusted certificates cannot be DER-decoded "
            "(install with pip install cryptography)",
        )
    return "ok", f"cryptography {getattr(cryptography, '__version__', 'unknown')}"


# ---- 联网探针（仅 --probe） --------------------------------------------------


def probe_doh() -> Tuple[str, str]:
    """用 example.com 的 A 查询实测 DoH，主端点优先、备用端点兜底。"""
    endpoints = list(dns_module.DOH_ENDPOINTS)
    errors: List[str] = []
    for index, endpoint in enumerate(endpoints):
        result = fetch_json(
            endpoint,
            params={"name": "example.com", "type": "A"},
            headers={"Accept": "application/dns-json"},
            timeout=PROBE_TIMEOUT,
            rate_key="doh",
        )
        payload = result.json()
        if isinstance(payload, dict):
            status = payload.get("Status")
            if status == 0:
                if index == 0:
                    return "ok", f"{endpoint} answered an A query for example.com"
                primary_error = errors[0] if errors else "no usable answer"
                return (
                    "degraded",
                    f"primary {endpoints[0]} failed ({primary_error}); fallback {endpoint} answered",
                )
            detail = f"{endpoint}: DNS status {status if status is not None else 'missing'}"
            comment = str(payload.get("Comment") or "").strip()
            if comment:
                detail += f" ({comment})"
            errors.append(detail)
            continue
        if result.error:
            errors.append(f"{endpoint}: {result.error}")
        else:
            errors.append(
                f"{endpoint}: non-JSON response (status={result.status or 'n/a'})"
            )
    return "error", "no DoH endpoint answered: " + "; ".join(errors)


def probe_ip_geo() -> Tuple[str, str]:
    """用固定公网 IP 实测 IP 归属，ip-api 为主、ipinfo 为兜底。"""
    sample = "1.1.1.1"
    result = ipgeo.collect_ip(sample)
    source = result.get("source")
    if source == "ip-api":
        return "ok", f"ip-api answered for {sample}"
    if source == "ipinfo":
        return "degraded", "ip-api failed; fallback ipinfo answered"
    return "error", f"ip-api and ipinfo both failed: {result.get('error') or 'unknown error'}"


def probe_whois_43() -> Tuple[str, str]:
    """直连 WHOIS 43 端口做一次最小查询，确认 TCP 43 未被阻断。"""
    host, port = "whois.verisign-grs.com", 43
    try:
        with socket.create_connection((host, port), timeout=PROBE_TIMEOUT) as sock:
            sock.settimeout(PROBE_TIMEOUT)
            sock.sendall(b"example.com\r\n")
            data = sock.recv(512)
    except socket.timeout:
        return "error", f"{host}:{port} timed out after {PROBE_TIMEOUT:g}s"
    except OSError as exc:
        return "error", f"{host}:{port} unreachable: {exc}"
    if not data:
        return "degraded", f"{host}:{port} connected but returned no data"
    return "ok", f"{host}:{port} answered ({len(data)} bytes)"


def probe_tls() -> Tuple[str, str]:
    """对 example.com 做一次带校验的 TLS 握手。"""
    result = tls_module.collect_tls("example.com", timeout=PROBE_TIMEOUT)
    if result.get("ok") and result.get("trusted"):
        if result.get("weak_protocol"):
            return (
                "degraded",
                f"example.com negotiated weak protocol {result.get('tls_version')}",
            )
        detail = (
            "example.com certificate trusted, issuer="
            f"{result.get('issuer')}, days_remaining={result.get('days_remaining')}"
        )
        if result.get("tls_version"):
            detail += f", tls={result.get('tls_version')}"
        if result.get("expiry_bucket"):
            detail += f", expiry_bucket={result.get('expiry_bucket')}"
        return "ok", detail
    if result.get("ok"):
        reason = result.get("verification_error") or result.get("error") or "unknown"
        return "degraded", f"certificate read but not trusted: {reason}"
    return "error", f"handshake failed: {result.get('error') or 'unknown error'}"


OFFLINE_CHECKS: Tuple[Tuple[str, Callable[[], Tuple[str, str]]], ...] = (
    ("python", check_python),
    ("requests", check_requests),
    ("python-whois", check_python_whois),
    ("ssl", check_ssl),
    ("socket", check_socket),
    ("cryptography", check_cryptography),
)

PROBE_CHECKS: Tuple[Tuple[str, Callable[[], Tuple[str, str]]], ...] = (
    ("doh", probe_doh),
    ("ip_geo", probe_ip_geo),
    ("whois_43", probe_whois_43),
    ("tls", probe_tls),
)


def _run_check(name: str, group: str, fn: Callable[[], Tuple[str, str]]) -> Dict[str, Any]:
    """执行单项检查：任何异常都收敛成该项的 ``error``，并做密钥脱敏。"""
    try:
        status, detail = fn()
    except Exception as exc:  # noqa: BLE001 - 单项异常隔离
        status, detail = "error", f"{type(exc).__name__}: {exc}"
    if status not in STATUSES:
        status = "error"
    return {
        "name": name,
        "group": group,
        "status": status,
        "detail": redact(str(detail))[:_MAX_DETAIL],
    }


def run_doctor(probe: bool = False) -> Dict[str, Any]:
    """
    生成自检报告（不抛异常）。

    Args:
        probe: 是否执行联网探针（DoH / IP 归属 / WHOIS 43 / TLS）

    Returns:
        ``{"probe", "python", "overall", "checks": [...], "summary": {...}}``
    """
    checks: List[Dict[str, Any]] = []
    for name, fn in OFFLINE_CHECKS:
        checks.append(_run_check(name, "offline", fn))
    for name, fn in PROBE_CHECKS:
        if probe:
            checks.append(_run_check(name, "probe", fn))
        else:
            checks.append(
                {
                    "name": name,
                    "group": "probe",
                    "status": "off",
                    "detail": "not run (pass --probe for a live check)",
                }
            )

    summary = {status: 0 for status in STATUSES}
    for check in checks:
        summary[check["status"]] += 1

    if summary["error"]:
        overall = "error"
    elif summary["degraded"]:
        overall = "degraded"
    else:
        overall = "ok"

    return {
        "probe": bool(probe),
        "python": platform.python_version(),
        "overall": overall,
        "checks": checks,
        "summary": summary,
    }
