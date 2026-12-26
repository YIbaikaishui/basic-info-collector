"""
IP 归属信息采集

数据源选型（都不需要 API key）：
- ip-api.com：免费额度 45 次/分钟，HTTP only（HTTPS 需付费），字段含 ASN/AS 名/城市；
- ipinfo.io：兜底，匿名额度足够低频使用。

任何失败都降级成 ``unknown`` 字段，不影响调用方。
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, Optional

from .http import FetchResult, fetch_json
from .utils import domain_from_url

IP_API_FIELDS = ",".join(
    [
        "status",
        "message",
        "country",
        "countryCode",
        "regionName",
        "city",
        "isp",
        "org",
        "as",
        "asname",
        "query",
    ]
)

IP_API_URL = "http://ip-api.com/json/{ip}"
IPINFO_URL = "https://ipinfo.io/{ip}/json"


def empty(ip: str, error: str = "") -> Dict[str, Any]:
    return {
        "ip": ip,
        "version": 0,
        "is_private": False,
        "asn": None,
        "as_name": None,
        "as_org": None,
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "isp": None,
        "source": None,
        "error": error or None,
    }


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _parse_asn(raw_as: Optional[str]) -> Dict[str, Optional[str]]:
    """
    把 ``"AS15169 Google LLC"`` 拆成 asn / as_name。
    """
    if not raw_as:
        return {"asn": None, "as_name": None, "as_org": None}
    parts = str(raw_as).strip().split(" ", 1)
    asn = parts[0].upper() if parts and parts[0].upper().startswith("AS") else None
    as_name = parts[1] if len(parts) > 1 else None
    return {"asn": asn, "as_name": as_name, "as_org": as_name}


def _from_ip_api(ip: str) -> Optional[Dict[str, Any]]:
    result: FetchResult = fetch_json(
        IP_API_URL.format(ip=ip),
        params={"fields": IP_API_FIELDS},
        rate_key="ip-api",
        timeout=8,
    )
    payload = result.json()
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return None
    as_fields = _parse_asn(payload.get("as"))
    return {
        "ip": payload.get("query") or ip,
        "version": ipaddress.ip_address(ip).version,
        "is_private": False,
        "asn": as_fields["asn"],
        "as_name": payload.get("asname") or as_fields["as_name"],
        "as_org": as_fields["as_org"],
        "country": payload.get("country"),
        "country_code": payload.get("countryCode"),
        "region": payload.get("regionName"),
        "city": payload.get("city"),
        "isp": payload.get("isp"),
        "source": "ip-api",
        "error": None,
    }


def _from_ipinfo(ip: str) -> Optional[Dict[str, Any]]:
    result: FetchResult = fetch_json(
        IPINFO_URL.format(ip=ip), rate_key="ip-api", timeout=8
    )
    payload = result.json()
    if not isinstance(payload, dict) or "ip" not in payload:
        return None
    org = payload.get("org") or ""
    as_fields = _parse_asn(org)
    return {
        "ip": payload.get("ip") or ip,
        "version": ipaddress.ip_address(ip).version,
        "is_private": False,
        "asn": as_fields["asn"],
        "as_name": as_fields["as_name"],
        "as_org": org or None,
        "country": payload.get("country"),
        "country_code": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "isp": None,
        "source": "ipinfo",
        "error": None,
    }


def collect_ip(target: str) -> Dict[str, Any]:
    """
    收集单个 IP 或域名的归属信息。

    Args:
        target: IP 地址或域名（域名会先做 A 记录解析，解析放在 collect dns 里）

    Returns:
        统一结构；私有地址直接本地判定，不发请求
    """
    raw = (target or "").strip()
    ip = raw
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        # 不是 IP，按域名处理：交给调用方先解析，这里尝试解析
        from .dns import first_ip

        resolved = first_ip(domain_from_url(raw))
        if not resolved:
            return empty(raw, "could not resolve domain to an IPv4 address")
        ip = resolved

    if is_private_ip(ip):
        result = empty(ip)
        result["version"] = ipaddress.ip_address(ip).version
        result["is_private"] = True
        return result

    for parser in (_from_ip_api, _from_ipinfo):
        try:
            data = parser(ip)
        except ValueError:
            data = None
        if data:
            return data
    return empty(ip, "all geo lookup providers failed")


def collect_ip_batch(targets: list) -> list:
    """批量查询，逐个降级。"""
    return [collect_ip(item) for item in targets]


def to_pretty(data: Dict[str, Any]) -> str:
    """调试用的一行摘要。"""
    if not data.get("ip"):
        return "unknown"
    if data.get("is_private"):
        return f"{data['ip']} (private)"
    return json.dumps(
        {k: data.get(k) for k in ("ip", "asn", "country", "city")}, ensure_ascii=False
    )
