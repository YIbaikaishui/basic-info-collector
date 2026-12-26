"""
网站信息收集模块

一次请求抓主页，其余维度（DNS / IP / TLS / 指纹 / robots / favicon / ICP）
都在同一份结果上派生，避免对目标站重复打请求。

对外契约保持不变：``data.info`` 里始终有 ``domain`` / ``basic`` / ``contact`` /
``robots`` / ``server`` 五个键，新增维度只做追加，不改原有字段。

B1-7 精硬：
- 响应体解码优先级：Header charset → BOM → meta charset → gb18030 回退（见 ``core.http``）；
- HTML 解析改用标准库 ``html.parser.HTMLParser``，不依赖属性顺序/引号风格，自动解实体；
- 追加 ``redirects`` / ``fetch`` / ``security_headers`` / ``structured_data``；
- ``assets`` 以最终 URL 为 base，跨站重定向记录 ``final_domain``；
- ``insecure=True``（TLS 校验失败后降级抓取）明确暴露在 ``fetch.insecure`` 与顶层 ``insecure``。
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional

from . import contacts, dns, fingerprint, ipgeo, site_assets, tls
from .http import FetchResult, fetch, get_header
from .utils import normalize_domain, normalize_url, domain_from_url

JSON_LD_MAX_BLOCKS = 10
JSON_LD_MAX_ITEMS = 5
JSON_LD_MAX_RAW_CHARS = 100_000
JSON_LD_MAX_TEXT = 200

SECURITY_HEADER_SPECS = (
    ("hsts", "Strict-Transport-Security"),
    ("csp", "Content-Security-Policy"),
    ("x_frame_options", "X-Frame-Options"),
    ("x_content_type_options", "X-Content-Type-Options"),
    ("referrer_policy", "Referrer-Policy"),
    ("permissions_policy", "Permissions-Policy"),
)


class _PageParser(HTMLParser):
    """收集 title / meta / canonical / html lang / JSON-LD 的容错解析器。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._title_done = False
        self.meta_name: Dict[str, str] = {}
        self.meta_property: Dict[str, str] = {}
        self.canonical: Optional[str] = None
        self.lang: Optional[str] = None
        self.json_ld_raw: List[str] = []
        self._in_jsonld = False
        self._jsonld_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Any]) -> None:
        tag = tag.lower()
        attrs_map: Dict[str, str] = {}
        for key, value in attrs:
            if key is None:
                continue
            attrs_map.setdefault(key.lower(), value if value is not None else "")
        if tag == "html":
            lang = (attrs_map.get("lang") or "").strip()
            if lang and self.lang is None:
                self.lang = lang
        elif tag == "title":
            if not self._title_done:
                self._in_title = True
        elif tag == "meta":
            content = (attrs_map.get("content") or "").strip()
            name = (attrs_map.get("name") or "").strip().lower()
            prop = (attrs_map.get("property") or "").strip().lower()
            if name and name not in self.meta_name:
                self.meta_name[name] = content
            if prop and prop not in self.meta_property:
                self.meta_property[prop] = content
        elif tag == "link":
            rel = (attrs_map.get("rel") or "").lower().split()
            href = (attrs_map.get("href") or "").strip()
            if "canonical" in rel and href and self.canonical is None:
                self.canonical = href
        elif tag == "script":
            script_type = (attrs_map.get("type") or "").strip().lower()
            if script_type == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_jsonld:
            self._jsonld_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title" and self._in_title:
            self._in_title = False
            self._title_done = True
        elif tag == "script" and self._in_jsonld:
            self._in_jsonld = False
            raw = "".join(self._jsonld_buf).strip()
            if raw:
                self.json_ld_raw.append(raw)
            self._jsonld_buf = []


def _summarize_json_ld(blocks: List[str]) -> List[Dict[str, Any]]:
    """安全解析 JSON-LD 为限条数/限长度的摘要；畸形块直接忽略。"""
    summaries: List[Dict[str, Any]] = []
    for raw in blocks[:JSON_LD_MAX_BLOCKS]:
        if len(summaries) >= JSON_LD_MAX_ITEMS:
            break
        if len(raw) > JSON_LD_MAX_RAW_CHARS:
            continue
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if (
            isinstance(payload, dict)
            and isinstance(payload.get("@graph"), list)
            and not any(key in payload for key in ("@type", "name"))
        ):
            payload = payload["@graph"]
        items = payload if isinstance(payload, list) else [payload]
        for item in items:
            if len(summaries) >= JSON_LD_MAX_ITEMS:
                break
            if not isinstance(item, dict):
                continue
            summary: Dict[str, Any] = {}
            type_value = item.get("@type")
            if isinstance(type_value, str) and type_value.strip():
                summary["type"] = type_value.strip()[:80]
            elif isinstance(type_value, list):
                types = [str(value)[:80] for value in type_value[:5] if value is not None]
                if types:
                    summary["type"] = types
            for key in ("name", "url", "telephone", "email"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    summary[key] = value.strip()[:JSON_LD_MAX_TEXT]
            if summary:
                summaries.append(summary)
    return summaries


def _search(pattern: str, text: str) -> str:
    match = re.search(pattern, text or "", re.IGNORECASE | re.DOTALL)
    return match.group(1).strip() if match else ""


def parse_basic(
    url: str,
    html: str,
    status_code: int,
    final_url: Optional[str] = None,
    encoding: Optional[str] = None,
) -> Dict[str, Any]:
    """从已抓到的 HTML 里解析站点基本信息（不发请求）。

    用 ``HTMLParser`` 解析：属性顺序、单双引号、无引号属性与 HTML 实体都能正确处理。
    """
    parser = _PageParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:  # noqa: BLE001 - 畸形 HTML 不应中断采集
        pass
    return {
        "url": url,
        "final_url": final_url or url,
        "encoding": encoding,
        "status_code": status_code,
        "title": " ".join(parser.title.split()),
        "description": parser.meta_name.get("description", ""),
        "keywords": parser.meta_name.get("keywords", ""),
        "canonical": parser.canonical,
        "language": parser.lang or None,
        "open_graph": {
            "title": parser.meta_property.get("og:title", ""),
            "description": parser.meta_property.get("og:description", ""),
            "image": parser.meta_property.get("og:image", ""),
            "site_name": parser.meta_property.get("og:site_name", ""),
        },
        "structured_data": {"json_ld": _summarize_json_ld(parser.json_ld_raw)},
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
        # 资产抓取所用的最终域名（跨站重定向时与 info.domain 不同）
        "final_domain": domain_from_url(url) or None,
    }


def build_server(url: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """从已抓到的响应头里提取服务器信息（不发请求，响应头大小写无关）。"""
    return {
        "url": url,
        "server": get_header(headers, "Server"),
        "powered_by": get_header(headers, "X-Powered-By"),
        "content_type": get_header(headers, "Content-Type"),
        "connection": get_header(headers, "Connection"),
    }


def build_security_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """六类常见安全响应头的存在性与原始值（仅陈述事实，不做好坏评分）。"""
    out: Dict[str, Any] = {}
    notes: List[str] = []
    for key, header_name in SECURITY_HEADER_SPECS:
        value = get_header(headers, header_name)
        present = bool(value)
        out[key] = {"present": present, "value": value}
        if not present:
            notes.append(f"{key}: not set")
            continue
        if key == "hsts":
            match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
            if match:
                notes.append(f"hsts: max-age={match.group(1)}")
                if int(match.group(1)) == 0:
                    notes.append("hsts: max-age=0 disables HSTS")
            else:
                notes.append("hsts: max-age not specified")
            if "includesubdomains" in value.lower():
                notes.append("hsts: includes subdomains")
            if "preload" in value.lower():
                notes.append("hsts: preload requested")
        elif key == "csp":
            lowered = value.lower()
            if "'unsafe-inline'" in lowered:
                notes.append("csp: allows 'unsafe-inline'")
            if "'unsafe-eval'" in lowered:
                notes.append("csp: allows 'unsafe-eval'")
            if "upgrade-insecure-requests" in lowered:
                notes.append("csp: contains upgrade-insecure-requests")
            if "default-src" in lowered:
                notes.append("csp: defines default-src")
        elif key == "x_frame_options":
            notes.append(f"x_frame_options: {value.strip().lower()}")
        elif key == "x_content_type_options":
            if value.strip().lower() == "nosniff":
                notes.append("x_content_type_options: nosniff")
        elif key == "referrer_policy":
            notes.append(f"referrer_policy: {value.strip().lower()}")
        elif key == "permissions_policy":
            notes.append("permissions_policy: present")
    out["notes"] = notes
    return out


def _fetch_summary(result: FetchResult, final_url: str) -> Dict[str, Any]:
    """一次主页抓取的精简事实视图。"""
    return {
        "ok": bool(result.ok),
        "status": result.status,
        "final_url": final_url,
        "insecure": bool(result.insecure),
        "redirect_count": len(result.history or []),
        "elapsed": result.elapsed,
        "truncated": bool(result.truncated),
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


def _pick_resolved_ip(dns_info: Dict[str, Any]) -> str:
    """先 A 后 AAAA 取第一条已解析的地址。"""
    records = (dns_info or {}).get("records") or {}
    for rtype in ("A", "AAAA"):
        values = records.get(rtype) or []
        if values:
            return str(values[0])
    return ""


# ---- 兼容旧调用的独立函数（每个函数自己发一次请求） -------------------------


def get_basic_info(url: str) -> Dict[str, Any]:
    """获取网站基本信息（状态码、标题、描述、关键词）。"""
    target = normalize_url(url)
    result = fetch(target, timeout=10)
    final_url = result.url or target
    return parse_basic(
        target, result.text, result.status, final_url=final_url,
        encoding=result.encoding or None,
    )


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
    ``assets`` / robots 以最终 URL（跟随重定向后）为 base。

    Args:
        url: 网站 URL 或裸域名
        enrich: 是否附带 DNS/IP/TLS 等联网维度（测试里可关掉）
    """
    target = normalize_url(url.rstrip("/"))
    domain = domain_from_url(url) or normalize_domain(url)
    result = fetch(target, timeout=10)
    final_url = result.url or target
    final_domain = domain_from_url(final_url)
    html = result.text if result.ok else ""
    # robots.txt 只抓一次：旧字段 robots 与 assets.robots 共用同一份结果（以最终 URL 为 base）
    robots_probe = site_assets.get_robots(final_url)

    basic = parse_basic(
        target, html, result.status, final_url=final_url,
        encoding=result.encoding or None,
    )
    payload: Dict[str, Any] = {
        "domain": domain,
        "basic": basic,
        "contact": build_contact(final_url, html),
        "robots": _legacy_robots(robots_probe),
        # 响应头来自上面那次主页请求，不再二次抓取主页
        "server": build_server(final_url, result.headers),
        "redirects": list(result.history or []),
        "fetch": _fetch_summary(result, final_url),
        "security_headers": build_security_headers(result.headers),
        "structured_data": basic["structured_data"],
        "insecure": bool(result.insecure),
    }

    fp = fingerprint.detect(result.headers, html)
    payload["fingerprint"] = fp
    # 旧字段补充：server 里也带上指纹视角的结论，方便只看 server 的调用方
    payload["server"]["technologies"] = fp["technologies"]
    payload["server"]["cdn"] = fp["cdn"]

    assets = build_assets(final_url, html, robots=robots_probe)
    assets["final_domain"] = final_domain or assets.get("final_domain")
    payload["assets"] = assets
    payload["icp"] = assets["icp"]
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

    resolved_ip = _pick_resolved_ip(dns_info)
    payload["ip"] = (
        ipgeo.collect_ip(resolved_ip)
        if resolved_ip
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
