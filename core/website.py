"""
网站信息收集模块

一次请求抓主页，其余维度（DNS / IP / TLS / 指纹 / robots / favicon / ICP）
都在同一份结果上派生，避免对目标站重复打请求。

对外契约保持不变：``data.info`` 里始终有 ``domain`` / ``basic`` / ``contact`` /
``robots`` / ``server`` 五个键，新增维度只做追加，不改原有字段。
"""

from __future__ import annotations

import re
from typing import Any, Dict

from . import contacts, dns, fingerprint, ipgeo, site_assets, tls
from .http import FetchResult, fetch
from .utils import normalize_domain, normalize_url, domain_from_url


def _search(pattern: str, text: str) -> str:
    match = re.search(pattern, text or "", re.IGNORECASE | re.DOTALL)
    return match.group(1).strip() if match else ""


def parse_basic(url: str, html: str, status_code: int) -> Dict[str, Any]:
    """从已抓到的 HTML 里解析站点基本信息（不发请求）。"""
    canonical = _search(
        r'<link[^>]+rel=["\']canonical["\'][^>]*href=["\']([^"\']+)["\']', html
    ) or _search(
        r'<link[^>]+href=["\']([^"\']+)["\'][^>]*rel=["\']canonical["\']', html
    )
    return {
        "url": url,
        "status_code": status_code,
        "title": _search(r"<title[^>]*>([^<]+)</title>", html),
        "description": _search(
            r'<meta[^>]*name=["\']description["\'][^>]*content=["\']([^"\']+)["\']', html
        )
        or _search(
            r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']description["\']', html
        ),
        "keywords": _search(
            r'<meta[^>]*name=["\']keywords["\'][^>]*content=["\']([^"\']+)["\']', html
        )
        or _search(
            r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']keywords["\']', html
        ),
        "canonical": canonical or None,
        "language": _search(r'<html[^>]+lang=["\']([^"\']+)["\']', html) or None,
        "open_graph": {
            "title": _search(r'<meta[^>]+property=["\']og:title["\'][^>]*content=["\']([^"\']+)["\']', html),
            "description": _search(
                r'<meta[^>]+property=["\']og:description["\'][^>]*content=["\']([^"\']+)["\']',
                html,
            ),
            "image": _search(
                r'<meta[^>]+property=["\']og:image["\'][^>]*content=["\']([^"\']+)["\']',
                html,
            ),
            "site_name": _search(
                r'<meta[^>]+property=["\']og:site_name["\'][^>]*content=["\']([^"\']+)["\']',
                html,
            ),
        },
    }


def build_contact(url: str, html: str) -> Dict[str, Any]:
    """联系方式：保留原有 emails/phones/addresses，追加社交与微信字段。"""
    extracted = contacts.extract_all(html)
    return {
        "url": url,
        "emails": extracted["emails"],
        "phones": extracted["phones"],
        "addresses": extracted["addresses"],
        "social": extracted["social"],
        "social_summary": contacts.social_summary(extracted),
        "wechat": extracted["wechat"],
    }


def build_assets(url: str, html: str) -> Dict[str, Any]:
    """robots / sitemap / favicon / ICP，在已抓到的 HTML 上派生。"""
    robots = site_assets.get_robots(url)
    return {
        "robots": robots,
        "sitemap": site_assets.get_sitemap(url, robots),
        "favicon": site_assets.get_favicon(url, html),
        "icp": site_assets.extract_icp(html),
    }


# ---- 兼容旧调用的独立函数（每个函数自己发一次请求） -------------------------


def get_basic_info(url: str) -> Dict[str, Any]:
    """获取网站基本信息（状态码、标题、描述、关键词）。"""
    target = normalize_url(url)
    result = fetch(target, timeout=10)
    return parse_basic(target, result.text, result.status)


def get_contact_info(url: str) -> Dict[str, Any]:
    """获取网站联系信息（邮箱、电话、地址、社交主页）。"""
    target = normalize_url(url)
    html = fetch(target, timeout=10).text if target else ""
    return build_contact(target, html)


def get_robots_txt(url: str) -> Dict[str, Any]:
    """读取 robots.txt（旧接口，返回 exists/content）。"""
    probe = site_assets.get_robots(url)
    return {
        "url": probe["url"],
        "exists": probe["exists"],
        "content": probe["content_preview"],
    }


def get_server_info(url: str) -> Dict[str, Any]:
    """获取服务器信息（服务器类型、X-Powered-By 等）。"""
    target = normalize_url(url)
    result: FetchResult = fetch(target, timeout=10, read_body=False)
    headers = result.headers
    return {
        "url": target,
        "server": headers.get("Server", ""),
        "powered_by": headers.get("X-Powered-By", ""),
        "content_type": headers.get("Content-Type", ""),
        "connection": headers.get("Connection", ""),
    }


def collect_website(url: str, enrich: bool = True) -> Dict[str, Any]:
    """
    收集网站综合信息。

    主页只抓一次；DNS / TLS / IP 归属属于外部维度，失败一律降级为空值。

    Args:
        url: 网站 URL 或裸域名
        enrich: 是否附带 DNS/IP/TLS 等联网维度（测试里可关掉）
    """
    target = normalize_url(url.rstrip("/"))
    domain = domain_from_url(url) or normalize_domain(url)
    result = fetch(target, timeout=10)
    html = result.text if result.ok else ""

    payload: Dict[str, Any] = {
        "domain": domain,
        "basic": parse_basic(target, html, result.status),
        "contact": build_contact(target, html),
        "robots": get_robots_txt(url),
        "server": get_server_info(target),
    }

    fp = fingerprint.detect(result.headers, html)
    payload["fingerprint"] = fp
    # 旧字段补充：server 里也带上指纹视角的结论，方便只看 server 的调用方
    payload["server"]["technologies"] = fp["technologies"]
    payload["server"]["cdn"] = fp["cdn"]

    payload["assets"] = build_assets(target, html)
    payload["icp"] = payload["assets"]["icp"]

    if not enrich:
        payload["dns"] = {
            "domain": domain,
            "records": {},
            "record_counts": {},
            "errors": ["enrich disabled"],
            "spf": dns.analyze_spf([]),
            "dmarc": dns.analyze_dmarc_empty(),
            "mx": [],
            "email_provider": None,
            "ns_provider": None,
        }
        payload["ip"] = ipgeo.empty("", "enrich disabled")
        payload["tls"] = tls.empty(domain, "enrich disabled")
        payload["errors"] = [f"fetch: {result.error}"] if result.error else []
        return payload

    dns_info = dns.collect_dns(domain)
    payload["dns"] = dns_info

    a_records = (dns_info.get("records") or {}).get("A") or []
    payload["ip"] = (
        ipgeo.collect_ip(a_records[0])
        if a_records
        else ipgeo.empty("", "no A record from DNS")
    )
    payload["tls"] = tls.collect_tls(domain)
    if payload["tls"].get("ok") and payload["tls"].get("days_remaining") is not None:
        payload["tls"]["expiring_soon"] = tls.is_expiring_soon(payload["tls"])

    errors = []
    if result.error:
        errors.append(f"fetch: {result.error}")
    payload["errors"] = errors
    return payload
