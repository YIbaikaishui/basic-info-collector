"""
网站信息收集模块

一次请求抓主页，其余维度（DNS / IP / TLS / 指纹 / robots / favicon / ICP）
都在同一份结果上派生，避免对目标站重复打请求。

对外契约保持不变：``data.info`` 里始终有 ``domain`` / ``basic`` / ``contact`` /
``robots`` / ``server`` 五个键，新增维度只做追加，不改原有字段。
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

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
        "language": _search(
            r'<html[^>]+lang=["\']?([a-zA-Z-]+)["\'\s>]', html
        )
        or None,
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


def build_assets(
    url: str, html: str, robots: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """robots / sitemap / favicon / ICP，在已抓到的 HTML 上派生。

    传入 ``robots``（``site_assets.get_robots`` 的结果）时直接复用，
    不再重复请求 robots.txt。
    """
    if robots is None:
        robots = site_assets.get_robots(url)
    return {
        "robots": robots,
        "sitemap": site_assets.get_sitemap(url, robots),
        "favicon": site_assets.get_favicon(url, html),
        "icp": site_assets.extract_icp(html),
    }


def build_server(url: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """从已抓到的响应头里提取服务器信息（不发请求）。"""
    return {
        "url": url,
        "server": headers.get("Server", ""),
        "powered_by": headers.get("X-Powered-By", ""),
        "content_type": headers.get("Content-Type", ""),
        "connection": headers.get("Connection", ""),
    }


def _asset_errors(assets: Dict[str, Any]) -> list:
    """把站点资产里 ``state == "unknown"`` 的失败原因汇总成列表。"""
    errors = []
    checks = (
        ("robots", (assets or {}).get("robots") or {}),
        ("sitemap", (assets or {}).get("sitemap") or {}),
        ("favicon", (assets or {}).get("favicon") or {}),
    )
    for name, item in checks:
        if item.get("state") == "unknown" or (
            item.get("exists") is None and item.get("error")
        ):
            errors.append(f"{name}: {item.get('error') or 'unknown error'}")
    return errors


def _legacy_robots(probe: Dict[str, Any]) -> Dict[str, Any]:
    """把 ``get_robots`` 的结果裁成旧接口的 url/exists/content 三键。"""
    return {
        "url": probe["url"],
        "exists": probe["exists"],
        "content": probe["content_preview"],
    }


# ---- 兼容旧调用的独立函数（每个函数自己发一次请求） -------------------------


def get_basic_info(url: str) -> Dict[str, Any]:
    """获取网站基本信息（状态码、标题、描述、关键词）。"""
    target = normalize_url(url)
    result = fetch(target, timeout=10)
    return parse_basic(target, result.text, result.status)


def get_contact_info(url: str) -> Dict[str, Any]:
    """获取网站联系信息（邮箱、电话、地址、社交主页）。

    不吞掉抓取失败：返回的字典追加 ``ok`` / ``error``，抓取失败时
    ``emails`` / ``phones`` 为空列表并给出 ``error``，由调用方（如 collect phone）
    把失败如实暴露给用户，而不是伪装成"页面上没有联系方式"。
    """
    target = normalize_url(url)
    result = fetch(target, timeout=10) if target else FetchResult(error="empty url")
    html = result.text if result.ok else ""
    contact = build_contact(target, html)
    contact["ok"] = bool(result.ok)
    if result.ok:
        contact["error"] = None
    else:
        contact["error"] = result.error or f"HTTP {result.status or 'n/a'}"
    return contact


def get_robots_txt(url: str) -> Dict[str, Any]:
    """读取 robots.txt（旧接口，返回 exists/content）。"""
    return _legacy_robots(site_assets.get_robots(url))


def get_server_info(url: str) -> Dict[str, Any]:
    """获取服务器信息（服务器类型、X-Powered-By 等）。"""
    target = normalize_url(url)
    result: FetchResult = fetch(target, timeout=10, read_body=False)
    return build_server(target, result.headers)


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
    # robots.txt 只抓一次：旧字段 robots 与 assets.robots 共用同一份结果
    robots_probe = site_assets.get_robots(target)

    payload: Dict[str, Any] = {
        "domain": domain,
        "basic": parse_basic(target, html, result.status),
        "contact": build_contact(target, html),
        "robots": _legacy_robots(robots_probe),
        # 响应头来自上面那次主页请求，不再二次抓取主页
        "server": build_server(target, result.headers),
    }

    fp = fingerprint.detect(result.headers, html)
    payload["fingerprint"] = fp
    # 旧字段补充：server 里也带上指纹视角的结论，方便只看 server 的调用方
    payload["server"]["technologies"] = fp["technologies"]
    payload["server"]["cdn"] = fp["cdn"]

    payload["assets"] = build_assets(target, html, robots=robots_probe)
    payload["icp"] = payload["assets"]["icp"]
    # 站点资产 unknown（被拦/5xx/超时等）单独留一份，并汇总进 errors
    asset_errors = _asset_errors(payload["assets"])
    payload["asset_errors"] = asset_errors

    if not enrich:
        payload["dns"] = dns.empty_dns(domain, "enrich disabled")
        payload["ip"] = ipgeo.empty("", "enrich disabled")
        payload["tls"] = tls.empty(domain, "enrich disabled")
        errors = [f"fetch: {result.error}"] if result.error else []
        payload["errors"] = errors + asset_errors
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
    payload["errors"] = errors + asset_errors
    return payload
