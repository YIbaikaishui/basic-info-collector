"""
IP 归属信息采集

数据源选型（都不需要 API key）：
- ip-api.com：免费额度 45 次/分钟，HTTP only（HTTPS 需付费），字段含 ASN/AS 名/城市；
- ipinfo.io：兜底，匿名额度足够低频使用。

输出统一约定：``country`` 是英文全名，``country_code`` 是 ISO2 大写代码；
ipinfo 只返回代码时用内置轻量映射补齐国家名，查不到就回退为代码本身。
域名目标先查 A，再查 AAAA（无 A 有 AAAA 时也能查到 IPv6 归属）。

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

# 轻量 ISO 3166-1 alpha-2 -> 英文全名映射（ipinfo 只给代码时补齐 country）
ISO2_NAMES: Dict[str, str] = {
    "AE": "United Arab Emirates", "AF": "Afghanistan", "AL": "Albania",
    "AM": "Armenia", "AO": "Angola", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina",
    "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso", "BG": "Bulgaria",
    "BH": "Bahrain", "BI": "Burundi", "BJ": "Benin", "BN": "Brunei",
    "BO": "Bolivia", "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan",
    "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada",
    "CD": "Democratic Republic of the Congo", "CF": "Central African Republic",
    "CG": "Republic of the Congo", "CH": "Switzerland", "CI": "Côte d'Ivoire",
    "CL": "Chile", "CM": "Cameroon", "CN": "China", "CO": "Colombia",
    "CR": "Costa Rica", "CU": "Cuba", "CV": "Cape Verde", "CY": "Cyprus",
    "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti", "DK": "Denmark",
    "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria",
    "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "ER": "Eritrea",
    "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji",
    "FO": "Faroe Islands", "FR": "France", "GA": "Gabon", "GB": "United Kingdom",
    "GE": "Georgia", "GH": "Ghana", "GI": "Gibraltar", "GL": "Greenland",
    "GM": "Gambia", "GN": "Guinea", "GR": "Greece", "GT": "Guatemala",
    "GY": "Guyana", "HK": "Hong Kong", "HN": "Honduras", "HR": "Croatia",
    "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IM": "Isle of Man", "IN": "India", "IQ": "Iraq",
    "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JM": "Jamaica",
    "JO": "Jordan", "JP": "Japan", "KE": "Kenya", "KG": "Kyrgyzstan",
    "KH": "Cambodia", "KR": "South Korea", "KW": "Kuwait", "KZ": "Kazakhstan",
    "LA": "Laos", "LB": "Lebanon", "LI": "Liechtenstein", "LK": "Sri Lanka",
    "LR": "Liberia", "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia",
    "LY": "Libya", "MA": "Morocco", "MC": "Monaco", "MD": "Moldova",
    "ME": "Montenegro", "MG": "Madagascar", "MK": "North Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MR": "Mauritania", "MT": "Malta", "MU": "Mauritius", "MV": "Maldives",
    "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique",
    "NA": "Namibia", "NE": "Niger", "NG": "Nigeria", "NI": "Nicaragua",
    "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand",
    "OM": "Oman", "PA": "Panama", "PE": "Peru", "PG": "Papua New Guinea",
    "PH": "Philippines", "PK": "Pakistan", "PL": "Poland", "PR": "Puerto Rico",
    "PS": "Palestine", "PT": "Portugal", "PY": "Paraguay", "QA": "Qatar",
    "RO": "Romania", "RS": "Serbia", "RU": "Russia", "RW": "Rwanda",
    "SA": "Saudi Arabia", "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden",
    "SG": "Singapore", "SI": "Slovenia", "SK": "Slovakia", "SL": "Sierra Leone",
    "SM": "San Marino", "SN": "Senegal", "SO": "Somalia", "SR": "Suriname",
    "SS": "South Sudan", "SV": "El Salvador", "SY": "Syria", "SZ": "Eswatini",
    "TD": "Chad", "TG": "Togo", "TH": "Thailand", "TJ": "Tajikistan",
    "TM": "Turkmenistan", "TN": "Tunisia", "TR": "Turkey", "TT": "Trinidad and Tobago",
    "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda",
    "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan",
    "VE": "Venezuela", "VG": "British Virgin Islands", "VN": "Vietnam",
    "YE": "Yemen", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}


def country_name(code: Optional[str]) -> Optional[str]:
    """ISO2 代码 -> 英文全名；映射里没有时回退为原代码。"""
    if not code:
        return None
    normalized = str(code).strip().upper()
    if not normalized:
        return None
    return ISO2_NAMES.get(normalized, normalized)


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
    code = (payload.get("countryCode") or "").strip().upper() or None
    country = payload.get("country") or country_name(code)
    return {
        "ip": payload.get("query") or ip,
        "version": ipaddress.ip_address(ip).version,
        "is_private": False,
        "asn": as_fields["asn"],
        "as_name": payload.get("asname") or as_fields["as_name"],
        "as_org": as_fields["as_org"],
        "country": country,
        "country_code": code,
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
    raw_country = (payload.get("country") or "").strip()
    code = raw_country.upper() if raw_country else None
    return {
        "ip": payload.get("ip") or ip,
        "version": ipaddress.ip_address(ip).version,
        "is_private": False,
        "asn": as_fields["asn"],
        "as_name": as_fields["as_name"],
        "as_org": org or None,
        "country": country_name(code),
        "country_code": code,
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
        target: IP 地址或域名（域名先查 A，再查 AAAA，再查归属）

    Returns:
        统一结构；私有地址直接本地判定，不发请求
    """
    raw = (target or "").strip()
    if not raw:
        return empty(raw, "empty target")
    ip = raw
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        # 不是 IP，按域名处理：先 A 后 AAAA
        from .dns import resolve_ip

        resolved = resolve_ip(domain_from_url(raw))
        if not resolved:
            return empty(raw, "could not resolve domain to an IPv4 or IPv6 address")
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
