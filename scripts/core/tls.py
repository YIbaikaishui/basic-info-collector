"""
TLS 证书采集

用标准库 ssl 直连 443 端口读取证书。

策略分两段：
1. 先做**正常校验收握手**——证书有效时 Python 会直接把 issuer/subject/SAN 解析成 dict，
   这是最完整、最省事的一条路径；
2. 校验失败（自签名、过期、链不完整）时退回 ``CERT_NONE`` 握手，只拿到 DER 字节；
   若环境里有可选的 ``cryptography`` 就继续解析，没有就如实返回"握手成功但无法解析"。

采集目标是"看证书写了什么"，不是"证明它可信"，所以第二阶段存在的意义是别让
一张过期证书把整个采集搞成空。
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .utils import domain_from_url


def _split_dn(dn) -> Dict[str, str]:
    """把 ((('commonName','x'),), ...) 摊平成 dict。"""
    out: Dict[str, str] = {}
    for rdn in dn or ():
        for key, value in rdn:
            out[key] = value
    return out


def _parse_cert_time(value: str) -> Optional[datetime]:
    """ssl 返回的时间是 ``Nov 24 23:48:34 2026 GMT`` 这种格式。"""
    if not value:
        return None
    normalized = " ".join(value.split())
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y %Z"):
        try:
            parsed = datetime.strptime(normalized, fmt)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_sans(cert: Dict[str, Any]) -> List[str]:
    sans: List[str] = []
    for key, value in cert.get("subjectAltName") or ():
        if key == "DNS":
            sans.append(value)
        elif key == "IP Address":
            sans.append(f"IP:{value}")
    return sans


def empty(host: str, error: str) -> Dict[str, Any]:
    return {
        "host": host,
        "ok": False,
        "trusted": None,
        "issuer": None,
        "issuer_org": None,
        "subject": None,
        "san": [],
        "san_count": 0,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "is_expired": None,
        "error": error,
    }


def _build(host: str, cert: Dict[str, Any], trusted: bool) -> Dict[str, Any]:
    issuer = _split_dn(cert.get("issuer"))
    subject = _split_dn(cert.get("subject"))
    sans = _parse_sans(cert)
    not_before = _parse_cert_time(cert.get("notBefore", ""))
    not_after = _parse_cert_time(cert.get("notAfter", ""))
    remaining = None
    expired = None
    if not_after:
        remaining = (not_after - datetime.now(timezone.utc)).days
        expired = remaining < 0
    return {
        "host": host,
        "ok": True,
        "trusted": trusted,
        "issuer": issuer.get("commonName") or issuer.get("organizationName"),
        "issuer_org": issuer.get("organizationName"),
        "subject": subject.get("commonName"),
        "san": sans,
        "san_count": len(sans),
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_remaining": remaining,
        "is_expired": expired,
        "error": None,
    }


def _handshake(host: str, port: int, timeout: float, verify: bool):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(), tls.getpeercert(binary_form=True)


def _decode_der(host: str, der: bytes) -> Optional[Dict[str, Any]]:
    """
    用可选的 cryptography 解 DER。没装就返回 None——不加硬依赖。
    """
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.backends import default_backend  # type: ignore
    except ImportError:
        return None

    try:
        certificate = x509.load_der_x509_certificate(der, default_backend())
    except Exception:
        return None

    def name_to_dict(name) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for attr in name:
            key = attr.oid._name
            out[key] = attr.value
        return out

    issuer = name_to_dict(certificate.issuer)
    subject = name_to_dict(certificate.subject)
    sans: List[str] = []
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        for entry in extension.value:
            if isinstance(entry, x509.DNSName):
                sans.append(entry.value)
            elif isinstance(entry, x509.IPAddress):
                sans.append(f"IP:{entry.value}")
    except Exception:
        pass

    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    return {
        "host": host,
        "ok": True,
        "trusted": False,
        "issuer": issuer.get("commonName") or issuer.get("organizationName"),
        "issuer_org": issuer.get("organizationName"),
        "subject": subject.get("commonName"),
        "san": sans,
        "san_count": len(sans),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - datetime.now(timezone.utc)).days,
        "is_expired": not_after < datetime.now(timezone.utc),
        "error": None,
    }


def collect_tls(target: str, port: int = 443, timeout: float = 8.0) -> Dict[str, Any]:
    """
    读取目标站点的 TLS 证书。

    Args:
        target: 域名或 URL
        port: 默认 443
        timeout: 连接超时秒数

    Returns:
        issuer / 有效期 / SAN / 剩余天数；连不上时 ``ok: false`` 并给出原因
    """
    host = domain_from_url(target)
    if not host:
        return empty("", "empty host")

    # 内部防御：CLI 层已校验 --port，这里兜住直接调用传进来的非法值
    if isinstance(port, bool):
        return empty(host, f"invalid port: {port!r} (must be an integer between 1 and 65535)")
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        return empty(host, f"invalid port: {port!r} (must be an integer between 1 and 65535)")
    if not 1 <= port_number <= 65535:
        return empty(host, f"invalid port: {port!r} (must be between 1 and 65535)")
    port = port_number

    try:
        cert, _der = _handshake(host, port, timeout, verify=True)
        if cert:
            return _build(host, cert, trusted=True)
    except ssl.SSLCertVerificationError as exc:
        verify_error = f"certificate not trusted: {exc.verify_message or exc}"
    except socket.timeout:
        return empty(host, "connection timed out")
    except ssl.SSLError as exc:
        verify_error = f"TLS error: {exc}"
    except OSError as exc:
        return empty(host, f"connection failed: {exc}")
    else:
        verify_error = "certificate was empty"

    # 校验收握手失败，退回不校验收，至少把证书内容读出来
    try:
        _cert, der = _handshake(host, port, timeout, verify=False)
    except socket.timeout:
        return empty(host, "connection timed out")
    except (ssl.SSLError, OSError) as exc:
        return empty(host, f"{verify_error}; retry failed: {exc}")

    decoded = _decode_der(host, der or b"")
    if decoded:
        decoded["verification_error"] = verify_error
        return decoded
    result = empty(host, f"{verify_error}; DER present but no decoder available")
    result["trusted"] = False
    return result


def is_expiring_soon(data: Dict[str, Any], threshold_days: int = 30) -> bool:
    """证书是否在阈值内到期，供上层做告警语义。"""
    remaining = data.get("days_remaining")
    if remaining is None:
        return False
    return remaining < threshold_days
