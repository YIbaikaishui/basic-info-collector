"""
TLS 证书采集

用标准库 ssl 直连 443 端口读取证书。

策略分两段：
1. 先做**正常校验收握手**——证书有效时 Python 会直接把 issuer/subject/SAN 解析成 dict，
   这是最完整、最省事的一条路径；
2. 校验失败（自签名、过期、链不完整）时退回 ``CERT_NONE`` 握手，只拿到 DER 字节；
   若环境里有可选的 ``cryptography`` 就继续解析，没有就如实返回"握手成功但无法解析"
   并给出安装提示。

采集目标是"看证书写了什么"，不是"证明它可信"，所以第二阶段存在的意义是别让
一张过期证书把整个采集搞成空。

B1-9 精硬：追加协商协议/密码套件（含 ``weak_protocol``）、``not_yet_valid``、
``expiry_bucket``（7/30 天边界）、``decoder``（ssl/cryptography/none）；时间解析改用
locale 无关的 ``email.utils.parsedate_to_datetime``；兼容旧版 cryptography 属性。
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple

from .utils import domain_from_url

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")
CRYPTOGRAPHY_INSTALL_HINT = "pip install cryptography"

# 旧版 cryptography 可能只暴露 dotted_string，这里补一份常见 DN OID 名称
_OID_NAMES = {
    "2.5.4.3": "commonName",
    "2.5.4.4": "surname",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.9": "streetAddress",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
    "2.5.4.12": "title",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "domainComponent",
}


def _split_dn(dn) -> Dict[str, str]:
    """把 ((('commonName','x'),), ...) 摊平成 dict。"""
    out: Dict[str, str] = {}
    for rdn in dn or ():
        for key, value in rdn:
            out[key] = value
    return out


def _parse_cert_time(value: str) -> Optional[datetime]:
    """
    解析证书时间（``Nov 24 23:48:34 2026 GMT`` 或 RFC 2822 形式）。

    用 ``email.utils.parsedate_to_datetime``，不依赖进程 locale。
    """
    if not value:
        return None
    normalized = " ".join(str(value).split())
    try:
        parsed = parsedate_to_datetime(normalized)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_sans(cert: Dict[str, Any]) -> List[str]:
    sans: List[str] = []
    for key, value in cert.get("subjectAltName") or ():
        if key == "DNS":
            sans.append(value)
        elif key == "IP Address":
            sans.append(f"IP:{value}")
    return sans


def expiry_bucket(days_remaining: Optional[int]) -> str:
    """剩余天数 → ``expired|critical|warning|ok|unknown``（7/30 天边界）。"""
    if days_remaining is None:
        return "unknown"
    if days_remaining < 0:
        return "expired"
    if days_remaining < 7:
        return "critical"
    if days_remaining < 30:
        return "warning"
    return "ok"


def _time_fields(not_before: Optional[datetime], not_after: Optional[datetime]) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    remaining = None
    expired = None
    not_yet_valid = None
    if not_after is not None:
        remaining = (not_after - now).days
        expired = remaining < 0
    if not_before is not None:
        not_yet_valid = not_before > now
    return {
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_remaining": remaining,
        "is_expired": expired,
        "not_yet_valid": not_yet_valid,
        "expiry_bucket": expiry_bucket(remaining),
    }


def _transport_empty() -> Dict[str, Any]:
    return {
        "tls_version": None,
        "cipher_suite": None,
        "cipher_protocol": None,
        "cipher_bits": None,
        "weak_protocol": None,
    }


def empty(host: str, error: str) -> Dict[str, Any]:
    result = {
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
        "not_yet_valid": None,
        "expiry_bucket": "unknown",
        "error": error,
        "decoder": "none",
    }
    result.update(_transport_empty())
    return result


def _normalize_handshake(value: Any) -> Dict[str, Any]:
    """``_handshake`` 返回 dict；兼容旧形态/测试替身返回的 ``(cert, der)`` 二元组。"""
    if isinstance(value, dict):
        out = dict(value)
    else:
        cert, der = value
        out = {"cert": cert, "der": der}
    for key, default in (
        ("cert", {}),
        ("der", b""),
        ("tls_version", None),
        ("cipher_suite", None),
        ("cipher_protocol", None),
        ("cipher_bits", None),
        ("weak_protocol", None),
    ):
        out.setdefault(key, default)
    return out


def _transport_from_handshake(handshake: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not handshake:
        return _transport_empty()
    transport = _transport_empty()
    for key in transport:
        transport[key] = handshake.get(key)
    return transport


def _build(
    host: str,
    cert: Dict[str, Any],
    trusted: bool,
    handshake: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    issuer = _split_dn(cert.get("issuer"))
    subject = _split_dn(cert.get("subject"))
    sans = _parse_sans(cert)
    not_before = _parse_cert_time(cert.get("notBefore", ""))
    not_after = _parse_cert_time(cert.get("notAfter", ""))
    result = {
        "host": host,
        "ok": True,
        "trusted": trusted,
        "issuer": issuer.get("commonName") or issuer.get("organizationName"),
        "issuer_org": issuer.get("organizationName"),
        "subject": subject.get("commonName"),
        "san": sans,
        "san_count": len(sans),
        "error": None,
        "decoder": "ssl",
    }
    result.update(_time_fields(not_before, not_after))
    result.update(_transport_from_handshake(handshake))
    return result


def _handshake(host: str, port: int, timeout: float, verify: bool) -> Dict[str, Any]:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
            try:
                version = tls.version()
            except Exception:  # noqa: BLE001 - 旧 SSL 对象可能没有 version()
                version = None
            try:
                cipher = tls.cipher()
            except Exception:  # noqa: BLE001
                cipher = None
            cipher_suite = cipher[0] if cipher and len(cipher) > 0 else None
            cipher_protocol = cipher[1] if cipher and len(cipher) > 1 else None
            cipher_bits = cipher[2] if cipher and len(cipher) > 2 else None
            return {
                "cert": cert,
                "der": der,
                "tls_version": version,
                "cipher_suite": cipher_suite,
                "cipher_protocol": cipher_protocol,
                "cipher_bits": cipher_bits,
                "weak_protocol": (version in WEAK_PROTOCOLS) if version else None,
            }


def _cryptography_available() -> bool:
    try:
        import cryptography  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


def _oid_name(oid: Any) -> str:
    """兼容新版/旧版 cryptography 的 OID 取名方式。"""
    name = getattr(oid, "_name", None)
    if name:
        return str(name)
    name = getattr(oid, "name", None)
    if name:
        return str(name)
    dotted = getattr(oid, "dotted_string", None)
    if dotted:
        return _OID_NAMES.get(str(dotted), str(dotted))
    return "unknown"


def _cert_name_to_dict(name: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for attr in name:
        key = _oid_name(getattr(attr, "oid", None))
        value = getattr(attr, "value", "")
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="replace")
        out[key] = str(value)
    return out


def _cert_times(certificate: Any) -> Tuple[Optional[datetime], Optional[datetime]]:
    """读取有效期：优先 ``*_utc``，旧版 cryptography 回退到 naive UTC 属性。"""
    not_before = getattr(certificate, "not_valid_before_utc", None)
    if not_before is None:
        not_before = getattr(certificate, "not_valid_before", None)
    not_after = getattr(certificate, "not_valid_after_utc", None)
    if not_after is None:
        not_after = getattr(certificate, "not_valid_after", None)
    if not_before is not None and not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=timezone.utc)
    if not_after is not None and not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return not_before, not_after


def _decode_der(host: str, der: bytes) -> Optional[Dict[str, Any]]:
    """
    用可选的 cryptography 解 DER。没装或解不出来就返回 None——不加硬依赖。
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

    issuer = _cert_name_to_dict(certificate.issuer)
    subject = _cert_name_to_dict(certificate.subject)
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

    not_before, not_after = _cert_times(certificate)
    result = {
        "host": host,
        "ok": True,
        "trusted": False,
        "issuer": issuer.get("commonName") or issuer.get("organizationName"),
        "issuer_org": issuer.get("organizationName"),
        "subject": subject.get("commonName"),
        "san": sans,
        "san_count": len(sans),
        "error": None,
        "decoder": "cryptography",
    }
    result.update(_time_fields(not_before, not_after))
    result.update(_transport_empty())
    return result


def collect_tls(target: str, port: int = 443, timeout: float = 8.0) -> Dict[str, Any]:
    """
    读取目标站点的 TLS 证书。

    Args:
        target: 域名或 URL
        port: 默认 443
        timeout: 连接超时秒数

    Returns:
        issuer / 有效期 / SAN / 剩余天数 / 协商协议与密码套件；连不上时 ``ok: false`` 并给出原因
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
        handshake = _normalize_handshake(_handshake(host, port, timeout, verify=True))
        cert = handshake.get("cert")
        if cert:
            return _build(host, cert, trusted=True, handshake=handshake)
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
        retry = _normalize_handshake(_handshake(host, port, timeout, verify=False))
    except socket.timeout:
        return empty(host, "connection timed out")
    except (ssl.SSLError, OSError) as exc:
        return empty(host, f"{verify_error}; retry failed: {exc}")

    decoded = _decode_der(host, retry.get("der") or b"")
    if decoded:
        decoded.update(_transport_from_handshake(retry))
        decoded["verification_error"] = verify_error
        return decoded
    if not _cryptography_available():
        hint = f" (install optional dependency: {CRYPTOGRAPHY_INSTALL_HINT})"
    else:
        hint = " (cryptography could not decode the certificate)"
    result = empty(host, f"{verify_error}; DER present but no decoder available{hint}")
    result["trusted"] = False
    return result


def is_expiring_soon(data: Dict[str, Any], threshold_days: int = 30) -> bool:
    """证书是否在阈值内到期，供上层做告警语义。"""
    remaining = data.get("days_remaining")
    if remaining is None:
        return False
    return remaining < threshold_days
