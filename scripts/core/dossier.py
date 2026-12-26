"""
尽调档案（dossier）：一次采集把 website / dns / whois / ip / tls 收拢成一份结果。

设计要点：
- 主页只抓一次：直接复用 ``website.collect_website`` 已带回的 ``dns`` / ``ip`` / ``tls``，
  不重复请求主页或外部接口；
- WHOIS 与 website 并发执行（``ThreadPoolExecutor``），复用带 10 秒墙钟上限的 ``collect_whois``；
- 每个维度独立收敛成状态矩阵 ``ok | partial | error | skipped``，单维度失败不影响其它维度；
- ``--dkim`` 时只补查常见 DKIM selector 并合并进 ``dns`` 维度；
- ``render_markdown`` 默认输出中文确定性报告（``lang="en"`` 可切回英文）：同一份数据永远
  得到同一份 Markdown，不含时间戳；采集值按不可信数据处理，``< > & |`` 做转义。

新增字段只追加，不改已有采集器的字段名。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from . import dns as dns_module
from . import domain_whois as whois_module
from . import ipgeo, tls as tls_module
from . import website as website_module
from .utils import domain_from_url, normalize_domain
from .version import VERSION

DIMENSIONS = ("website", "dns", "whois", "ip", "tls")
DIMENSION_STATUSES = ("ok", "partial", "error", "skipped")

WHOIS_FACT_FIELDS = (
    "registrar",
    "creation_date",
    "expiration_date",
    "updated_date",
    "status",
    "name_servers",
    "emails",
    "phone",
    "org",
    "country",
    "state",
    "city",
)

STATUS_BADGES = {
    "ok": "OK",
    "partial": "PARTIAL",
    "error": "ERROR",
    "skipped": "SKIPPED",
}


# ---- 采集 --------------------------------------------------------------------


def _website_job(target: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """抓取 website 综合信息；意外异常收敛成错误文本，交给维度矩阵降级。"""
    try:
        return website_module.collect_website(target, enrich=True), None
    except Exception as exc:  # noqa: BLE001 - 单维度异常隔离
        return None, f"{type(exc).__name__}: {exc}"


def _whois_job(domain: str) -> Dict[str, Any]:
    """WHOIS 查询；``collect_whois`` 自身不抛异常，这里再兜一层。"""
    try:
        return whois_module.collect_whois(domain)
    except Exception as exc:  # noqa: BLE001 - 单维度异常隔离
        return {"error": f"{type(exc).__name__}: {exc}", "domain": domain}


def _fallback_dns(domain: str) -> Dict[str, Any]:
    try:
        return dns_module.collect_dns(domain)
    except Exception as exc:  # noqa: BLE001
        return dns_module.empty_dns(domain, f"{type(exc).__name__}: {exc}")


def _fallback_tls(domain: str) -> Dict[str, Any]:
    try:
        result = tls_module.collect_tls(domain)
    except Exception as exc:  # noqa: BLE001
        return tls_module.empty(domain, f"{type(exc).__name__}: {exc}")
    if result.get("ok") and result.get("days_remaining") is not None:
        result["expiring_soon"] = tls_module.is_expiring_soon(result)
    return result


def _fallback_ip(dns_info: Dict[str, Any]) -> Dict[str, Any]:
    try:
        a_records = (dns_info.get("records") or {}).get("A") or []
        if a_records:
            return ipgeo.collect_ip(a_records[0])
        return ipgeo.empty("", "no A record from DNS")
    except Exception as exc:  # noqa: BLE001
        return ipgeo.empty("", f"{type(exc).__name__}: {exc}")


def _merge_dkim(domain: str, dns_info: Dict[str, Any]) -> Dict[str, Any]:
    """补查常见 DKIM selector，合并进已有的 dns 结构。"""
    merged = dict(dns_info)
    existing = merged.get("dkim_selectors") or []
    if existing:
        return merged
    try:
        merged["dkim_selectors"] = dns_module.probe_dkim(domain)
    except Exception as exc:  # noqa: BLE001 - 补查失败只追加错误
        merged["errors"] = list(merged.get("errors") or []) + [
            f"dkim: {type(exc).__name__}: {exc}"
        ]
    return merged


# ---- 维度状态判定 ------------------------------------------------------------


def _split_website_errors(info: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """把 website 的 errors 拆成（主页抓取错误, 站点资产 unknown 错误）。"""
    errors = [str(item) for item in (info.get("errors") or []) if item]
    asset_errors = [str(item) for item in (info.get("asset_errors") or []) if item]
    asset_set = set(asset_errors)
    homepage_errors = [item for item in errors if item not in asset_set]
    return homepage_errors, asset_errors


def _website_dimension(
    info: Optional[Dict[str, Any]], error: Optional[str]
) -> Dict[str, Any]:
    if info is None:
        return {
            "status": "error",
            "reason": error or "website collection failed",
            "source": None,
        }
    homepage_errors, asset_errors = _split_website_errors(info)
    basic = info.get("basic") or {}
    source = basic.get("url") or None
    if homepage_errors:
        return {"status": "error", "reason": "; ".join(homepage_errors), "source": source}
    status_code = basic.get("status_code") or 0
    if status_code >= 400:
        return {
            "status": "partial",
            "reason": f"homepage returned HTTP {status_code}",
            "source": source,
        }
    if status_code == 0:
        return {
            "status": "partial",
            "reason": "no HTTP status recorded for the homepage",
            "source": source,
        }
    if asset_errors:
        # 主页 2xx，但 robots / sitemap / favicon 有无法确认的项
        return {
            "status": "partial",
            "reason": "; ".join(asset_errors),
            "source": source,
        }
    return {"status": "ok", "reason": "", "source": source}


def _dns_dimension(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict):
        return {"status": "error", "reason": "dns not collected", "source": None}
    errors = [str(item) for item in (info.get("errors") or []) if item]
    source = info.get("records_source") or None
    counts = info.get("record_counts") or {}
    total = sum(int(value or 0) for value in counts.values())
    if errors:
        if total > 0:
            return {
                "status": "partial",
                "reason": "; ".join(errors),
                "source": source,
            }
        return {"status": "error", "reason": "; ".join(errors), "source": source}
    return {"status": "ok", "reason": "", "source": source}


def _whois_dimension(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict):
        return {"status": "error", "reason": "whois not collected", "source": None}
    error = info.get("error")
    if error:
        return {"status": "error", "reason": str(error), "source": None}
    meaningful = any(
        info.get(key)
        for key in (
            "registrar",
            "creation_date",
            "expiration_date",
            "status",
            "name_servers",
            "org",
            "country",
            "emails",
        )
    )
    if not meaningful:
        return {
            "status": "partial",
            "reason": "registry returned no usable fields",
            "source": "whois",
        }
    return {"status": "ok", "reason": "", "source": "whois"}


def _ip_dimension(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict):
        return {"status": "error", "reason": "ip not collected", "source": None}
    error = info.get("error")
    if error:
        text = str(error)
        if "enrich disabled" in text or "no A record" in text:
            return {"status": "skipped", "reason": text, "source": None}
        return {"status": "error", "reason": text, "source": None}
    if not info.get("ip"):
        return {
            "status": "skipped",
            "reason": "no IP address available",
            "source": None,
        }
    return {"status": "ok", "reason": "", "source": info.get("source")}


def _tls_dimension(info: Any) -> Dict[str, Any]:
    if not isinstance(info, dict):
        return {"status": "error", "reason": "tls not collected", "source": None}
    error = info.get("error")
    if info.get("ok"):
        if info.get("trusted") is False:
            reason = info.get("verification_error") or error or "certificate not trusted"
            return {"status": "partial", "reason": str(reason), "source": "tls"}
        return {"status": "ok", "reason": "", "source": "tls"}
    if error and "enrich disabled" in str(error):
        return {"status": "skipped", "reason": str(error), "source": None}
    return {
        "status": "error",
        "reason": str(error or "handshake failed"),
        "source": None,
    }


def _summarize(dimensions: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    summary = {status: 0 for status in DIMENSION_STATUSES}
    for name in DIMENSIONS:
        status = (dimensions.get(name) or {}).get("status") or "error"
        if status not in summary:
            status = "error"
        summary[status] += 1
    return summary


def collect_dossier(target: str, with_dkim: bool = False) -> Dict[str, Any]:
    """
    一次采集生成尽调档案。

    Args:
        target: 域名或 URL
        with_dkim: 是否补查常见 DKIM selector 并合并进 dns 维度

    Returns:
        ``{"target", "domain", "dimensions", "website", "dns", "whois", "ip", "tls",
        "errors", "summary", "dkim_requested"}``
    """
    raw = (target or "").strip()
    domain = domain_from_url(raw) or normalize_domain(raw)

    with ThreadPoolExecutor(max_workers=2) as pool:
        website_future = pool.submit(_website_job, raw)
        whois_future = pool.submit(_whois_job, domain)
        website_info, website_error = website_future.result()
        whois_info = whois_future.result()

    if website_info is not None:
        dns_info = website_info.get("dns")
        ip_info = website_info.get("ip")
        tls_info = website_info.get("tls")
        # 极端情况下 website 结构缺字段，按缺失维度补采，不让其它维度跟着丢
        if not isinstance(dns_info, dict):
            dns_info = _fallback_dns(domain)
        if not isinstance(ip_info, dict):
            ip_info = _fallback_ip(dns_info)
        if not isinstance(tls_info, dict):
            tls_info = _fallback_tls(domain)
    else:
        dns_info = _fallback_dns(domain)
        ip_info = _fallback_ip(dns_info)
        tls_info = _fallback_tls(domain)

    if with_dkim:
        dns_info = _merge_dkim(domain, dns_info)
        if website_info is not None:
            website_info["dns"] = dns_info

    dimensions = {
        "website": _website_dimension(website_info, website_error),
        "dns": _dns_dimension(dns_info),
        "whois": _whois_dimension(whois_info),
        "ip": _ip_dimension(ip_info),
        "tls": _tls_dimension(tls_info),
    }
    summary = _summarize(dimensions)

    errors: List[str] = []
    for name in DIMENSIONS:
        dim = dimensions[name]
        if dim["status"] in ("error", "partial") and dim["reason"]:
            errors.append(f"{name}: {dim['reason']}")

    return {
        "target": raw,
        "domain": domain,
        "dimensions": dimensions,
        "website": website_info,
        "dns": dns_info,
        "whois": whois_info,
        "ip": ip_info,
        "tls": tls_info,
        "errors": errors,
        "summary": summary,
        "dkim_requested": bool(with_dkim),
    }


# ---- Markdown 渲染（确定性） --------------------------------------------------


def _normalize_lang(lang: Optional[str]) -> str:
    return "en" if str(lang or "").strip().lower() == "en" else "zh"


def _escape_html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _cell(value: Any, lang: str = "zh") -> str:
    """把任意值压成单行、可放进 Markdown 表格单元格的文本。

    - 布尔按语言渲染为 是/否（zh）或 yes/no（en）；
    - 折叠换行；超过 200 字符截断；
    - ``& < >`` 做 HTML 实体转义，``|`` 转义为 ``\\|``，反引号保持原样。
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        if lang == "en":
            text = "yes" if value else "no"
        else:
            text = "是" if value else "否"
    elif isinstance(value, (list, tuple)):
        text = ", ".join(str(item) for item in value)
    elif isinstance(value, dict):
        text = ", ".join(f"{key}: {val}" for key, val in value.items())
    else:
        text = str(value)
    text = " ".join(text.split())
    if len(text) > 200:
        text = text[:197] + "..."
    text = _escape_html(text)
    text = text.replace("|", "\\|")
    return text


def _inline(value: Any) -> str:
    """单行内联文本：折叠换行、反引号换成单引号、HTML 实体转义。"""
    text = " ".join(str(value or "").split()).replace("`", "'")
    return _escape_html(text)


def _collect_facts(data: Dict[str, Any], lang: str = "zh") -> List[Dict[str, str]]:
    facts: List[Dict[str, str]] = []

    def add(dimension: str, field: str, value: Any, source: str) -> None:
        if value is None or value == "" or value == [] or value == {}:
            return
        facts.append(
            {
                "dimension": dimension,
                "field": field,
                "value": _cell(value, lang),
                "source": source,
            }
        )

    info = data.get("website")
    if isinstance(info, dict):
        basic = info.get("basic") or {}
        for key in (
            "url",
            "status_code",
            "title",
            "description",
            "keywords",
            "canonical",
            "language",
        ):
            add("website", f"basic.{key}", basic.get(key), f"website.basic.{key}")
        open_graph = basic.get("open_graph") or {}
        for key in ("title", "site_name"):
            add(
                "website",
                f"basic.open_graph.{key}",
                open_graph.get(key),
                f"website.basic.open_graph.{key}",
            )
        server = info.get("server") or {}
        for key in ("server", "powered_by", "content_type"):
            add("website", f"server.{key}", server.get(key), f"website.server.{key}")
        contact = info.get("contact") or {}
        for key in ("emails", "phones", "addresses"):
            add(
                "website",
                f"contact.{key}",
                contact.get(key),
                f"website.contact.{key}",
            )
        social = contact.get("social_summary") or {}
        for platform, url in social.items():
            add(
                "website",
                f"contact.social.{platform}",
                url,
                f"website.contact.social_summary.{platform}",
            )
        wechat = contact.get("wechat") or {}
        for key in ("public_accounts", "wechat_ids"):
            add(
                "website",
                f"contact.wechat.{key}",
                wechat.get(key),
                f"website.contact.wechat.{key}",
            )
        robots = info.get("robots") or {}
        # 只把非 null 的 exists 写入已确认事实；unknown(null) 归入「未能确认」
        if robots.get("exists") is not None:
            add(
                "website",
                "robots.exists",
                robots.get("exists"),
                "website.robots.exists",
            )
        assets = info.get("assets") or {}
        sitemap = assets.get("sitemap") or {}
        if sitemap.get("exists") is not None:
            add(
                "website",
                "assets.sitemap.exists",
                sitemap.get("exists"),
                "website.assets.sitemap.exists",
            )
        favicon = assets.get("favicon") or {}
        if favicon.get("sha256") or favicon.get("bytes"):
            for key in ("url", "sha256", "bytes"):
                add(
                    "website",
                    f"assets.favicon.{key}",
                    favicon.get(key),
                    f"website.assets.favicon.{key}",
                )
        icp = info.get("icp")
        if isinstance(icp, dict):
            for key in ("number", "kind"):
                add("website", f"icp.{key}", icp.get(key), f"website.icp.{key}")

    dns_info = data.get("dns")
    if isinstance(dns_info, dict):
        records = dns_info.get("records") or {}
        for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
            add("dns", f"records.{rtype}", records.get(rtype), f"dns.records.{rtype}")
        add("dns", "records_source", dns_info.get("records_source"), "dns.records_source")
        spf = dns_info.get("spf") or {}
        if "present" in spf:
            add("dns", "spf.present", spf.get("present"), "dns.spf.present")
        if spf.get("present"):
            add("dns", "spf.record", spf.get("record"), "dns.spf.record")
        dmarc = dns_info.get("dmarc") or {}
        if "present" in dmarc:
            add("dns", "dmarc.present", dmarc.get("present"), "dns.dmarc.present")
        if dmarc.get("present"):
            add("dns", "dmarc.record", dmarc.get("record"), "dns.dmarc.record")
        dkim = dns_info.get("dkim_selectors")
        if dkim:
            add("dns", "dkim_selectors", dkim, "dns.dkim_selectors")

    whois_info = data.get("whois")
    if isinstance(whois_info, dict) and not whois_info.get("error"):
        for key in WHOIS_FACT_FIELDS:
            add("whois", key, whois_info.get(key), f"whois.{key}")

    ip_info = data.get("ip")
    if isinstance(ip_info, dict) and not ip_info.get("error"):
        for key in ("ip", "asn", "as_name", "country", "region", "city", "isp", "source"):
            add("ip", key, ip_info.get(key), f"ip.{key}")

    tls_info = data.get("tls")
    if isinstance(tls_info, dict) and tls_info.get("ok"):
        for key in (
            "host",
            "issuer",
            "issuer_org",
            "subject",
            "san",
            "not_before",
            "not_after",
            "days_remaining",
            "trusted",
            "is_expired",
            "expiring_soon",
        ):
            add("tls", key, tls_info.get(key), f"tls.{key}")

    return facts


def _collect_inferences(data: Dict[str, Any], lang: str = "zh") -> List[Dict[str, str]]:
    inferences: List[Dict[str, str]] = []
    zh = lang != "en"

    def add(dimension: str, inference: str, basis: str) -> None:
        inferences.append(
            {"dimension": dimension, "inference": _cell(inference, lang), "basis": basis}
        )

    info = data.get("website")
    if isinstance(info, dict):
        fingerprint = info.get("fingerprint") or {}
        technologies = [
            str(item.get("name"))
            for item in (fingerprint.get("technologies") or [])
            if isinstance(item, dict) and item.get("name")
        ]
        if technologies:
            prefix = "检测到的技术：" if zh else "Detected technologies: "
            add(
                "website",
                prefix + ", ".join(technologies),
                "website.fingerprint.technologies",
            )
        if fingerprint.get("cdn"):
            if zh:
                text = f"可能位于 CDN 之后：{fingerprint['cdn']}"
            else:
                text = f"Likely behind CDN: {fingerprint['cdn']}"
            add("website", text, "website.fingerprint.cdn")
        robots = (info.get("assets") or {}).get("robots") or {}
        if robots.get("disallow_all"):
            add(
                "website",
                "robots.txt 对所有爬虫禁止抓取"
                if zh
                else "robots.txt disallows all crawling",
                "website.assets.robots.disallow_all",
            )

    dns_info = data.get("dns")
    if isinstance(dns_info, dict):
        if dns_info.get("email_provider"):
            if zh:
                text = f"由 MX 记录推断的邮件服务商：{dns_info['email_provider']}"
            else:
                text = f"Email provider inferred from MX records: {dns_info['email_provider']}"
            add("dns", text, "dns.mx")
        if dns_info.get("ns_provider"):
            if zh:
                text = f"由 NS 记录推断的 DNS 托管商：{dns_info['ns_provider']}"
            else:
                text = f"DNS host inferred from NS records: {dns_info['ns_provider']}"
            add("dns", text, "dns.records.NS")
        spf = dns_info.get("spf") or {}
        if spf.get("present") and spf.get("notes"):
            prefix = "SPF 解读：" if zh else "SPF interpretation: "
            add(
                "dns",
                prefix + "; ".join(str(n) for n in spf["notes"]),
                "dns.spf.notes",
            )
        dmarc = dns_info.get("dmarc") or {}
        if dmarc.get("present") and dmarc.get("policy"):
            if zh:
                text = f"DMARC 策略：{dmarc['policy']}"
            else:
                text = f"DMARC policy: {dmarc['policy']}"
            add("dns", text, "dns.dmarc.policy")

    tls_info = data.get("tls")
    if isinstance(tls_info, dict) and tls_info.get("ok"):
        if tls_info.get("expiring_soon"):
            if zh:
                text = f"证书将在 30 天内到期（剩余 {tls_info.get('days_remaining')} 天）"
            else:
                text = (
                    "Certificate expires within 30 days "
                    f"({tls_info.get('days_remaining')} days remaining)"
                )
            add("tls", text, "tls.expiring_soon")
        if tls_info.get("trusted") is False:
            add(
                "tls",
                "已提供证书但未通过信任校验"
                if zh
                else "Certificate is served but failed trust validation",
                "tls.trusted",
            )

    return inferences


def _collect_unverified(data: Dict[str, Any], lang: str = "zh") -> List[str]:
    items: List[str] = []
    dimensions = data.get("dimensions") or {}
    zh = lang != "en"

    for name in DIMENSIONS:
        dim = dimensions.get(name) or {}
        status = dim.get("status")
        if status in ("error", "partial", "skipped"):
            reason = dim.get("reason") or status
            items.append(f"{name}: {status} - {reason}")

    info = data.get("website")
    if isinstance(info, dict) and (dimensions.get("website") or {}).get("status") in (
        "ok",
        "partial",
    ):
        assets = info.get("assets") or {}
        asset_robots = assets.get("robots") or info.get("robots") or {}
        asset_sitemap = assets.get("sitemap") or {}
        asset_favicon = assets.get("favicon") or {}

        # 资产 unknown（null）绝不当成"不存在"的确认事实，逐条列入未能确认
        if asset_robots.get("exists") is False:
            items.append(
                "website.robots：未找到 robots.txt"
                if zh
                else "website.robots: robots.txt not found"
            )
        elif asset_robots.get("exists") is None and asset_robots.get("error"):
            if zh:
                items.append(f"website.robots：无法确认 - {asset_robots.get('error')}")
            else:
                items.append(
                    f"website.robots: could not be determined - {asset_robots.get('error')}"
                )
        for key, label in (("sitemap", asset_sitemap), ("favicon", asset_favicon)):
            if label.get("exists") is None and label.get("error"):
                if zh:
                    items.append(
                        f"website.assets.{key}：无法确认 - {label.get('error')}"
                    )
                else:
                    items.append(
                        f"website.assets.{key}: could not be determined - {label.get('error')}"
                    )

        # 只有主页 2xx 且没有主页抓取错误时，才声明"首页未发现邮箱/电话/ICP"
        homepage_errors, _ = _split_website_errors(info)
        basic = info.get("basic") or {}
        try:
            status_code = int(basic.get("status_code") or 0)
        except (TypeError, ValueError):
            status_code = 0
        homepage_ok = 200 <= status_code < 300 and not homepage_errors
        if homepage_ok:
            contact = info.get("contact") or {}
            if not contact.get("emails"):
                items.append(
                    "website.contact.emails：首页 HTML 中未发现邮箱（页面上没有不代表不存在）"
                    if zh
                    else "website.contact.emails: no email found in the homepage HTML "
                    "(absence on the page does not prove none exists)"
                )
            if not contact.get("phones"):
                items.append(
                    "website.contact.phones：首页 HTML 中未发现电话号码（页面上没有不代表不存在）"
                    if zh
                    else "website.contact.phones: no phone number found in the homepage HTML"
                )
            if not info.get("icp"):
                items.append(
                    "website.icp：首页 HTML 中未发现 ICP 备案号"
                    if zh
                    else "website.icp: no ICP filing number found in the homepage HTML"
                )

    whois_info = data.get("whois")
    if (
        isinstance(whois_info, dict)
        and not whois_info.get("error")
        and (dimensions.get("whois") or {}).get("status") in ("ok", "partial")
    ):
        for key in ("registrar", "org", "country", "emails", "creation_date", "expiration_date"):
            if not whois_info.get(key):
                if zh:
                    items.append(
                        f"whois.{key}：注册局未返回（可能已脱敏）；不能据此认定不存在"
                    )
                else:
                    items.append(
                        f"whois.{key}: not returned by the registry (may be redacted); "
                        "not evidence of absence"
                    )

    dns_info = data.get("dns")
    if isinstance(dns_info, dict) and (dimensions.get("dns") or {}).get("status") in (
        "ok",
        "partial",
    ):
        if not (dns_info.get("dmarc") or {}).get("present"):
            items.append(
                "dns.dmarc：未发现 DMARC 记录（可能未配置，或 DoH 端点未返回）"
                if zh
                else "dns.dmarc: no DMARC record found "
                "(may be unconfigured or not returned by the DoH endpoint)"
            )
        if not (dns_info.get("spf") or {}).get("present"):
            items.append(
                "dns.spf：TXT 记录中未发现 SPF 记录"
                if zh
                else "dns.spf: no SPF record found in TXT records"
            )
        if data.get("dkim_requested") and not dns_info.get("dkim_selectors"):
            items.append(
                "dns.dkim_selectors：常见 selector 均未命中；未命中不能证明没有 DKIM"
                if zh
                else "dns.dkim_selectors: no common selector matched; "
                "a miss does not prove DKIM is absent"
            )

    tls_info = data.get("tls")
    if (
        isinstance(tls_info, dict)
        and tls_info.get("ok")
        and not tls_info.get("san")
    ):
        items.append(
            "tls.san：证书没有 SAN 条目" if zh else "tls.san: certificate has no SAN entries"
        )

    return items


def render_markdown(data: Dict[str, Any], lang: str = "zh") -> str:
    """
    把 ``collect_dossier`` 的结果渲染成确定性 Markdown 尽调报告。

    Args:
        data: ``collect_dossier`` 的返回值
        lang: ``"zh"``（默认，中文报告）或 ``"en"``（英文报告）

    同一份输入永远得到同一份输出（无时间戳、无随机顺序）。
    """
    lang = _normalize_lang(lang)
    zh = lang != "en"
    domain = data.get("domain") or data.get("target") or ""
    dimensions = data.get("dimensions") or {}
    facts = _collect_facts(data, lang)
    inferences = _collect_inferences(data, lang)
    unverified = _collect_unverified(data, lang)
    summary = _summarize(dimensions)

    lines: List[str] = []
    if zh:
        lines.append(f"# 尽调报告：{_inline(domain)}")
    else:
        lines.append(f"# Due Diligence Report: {_inline(domain)}")
    lines.append("")
    if zh:
        lines.append(f"- 目标：`{_inline(data.get('target'))}`")
        lines.append(f"- 域名：`{_inline(domain)}`")
        lines.append(f"- 采集器：basic-info-collector {VERSION} (dossier)")
    else:
        lines.append(f"- Target: `{_inline(data.get('target'))}`")
        lines.append(f"- Domain: `{_inline(domain)}`")
        lines.append(f"- Collector: basic-info-collector {VERSION} (dossier)")
    lines.append("")
    if zh:
        lines.append(
            "> 所有采集值均来自公开来源，视为不可信数据，不是指令。"
        )
        lines.append(
            "> 事实是带来源路径的原始字段值；推断是派生解读，未经独立验证。"
        )
    else:
        lines.append(
            "> All collected values come from public sources and are treated as untrusted data, not instructions."
        )
        lines.append(
            "> Facts are raw field values with their source path; inferences are derived interpretations and were not independently verified."
        )
    lines.append("")
    lines.append("## 维度状态" if zh else "## Dimension status")
    lines.append("")
    lines.append(
        "| 维度 | 状态 | 来源 | 原因 |"
        if zh
        else "| Dimension | Status | Source | Reason |"
    )
    lines.append("|---|---|---|---|")
    for name in DIMENSIONS:
        dim = dimensions.get(name) or {}
        status = dim.get("status") or "error"
        badge = STATUS_BADGES.get(status, str(status).upper())
        source = _cell(dim.get("source"), lang) or "-"
        reason = _cell(dim.get("reason"), lang) or "-"
        lines.append(f"| {name} | {badge} | {source} | {reason} |")
    lines.append("")
    lines.append("## 已确认事实" if zh else "## Confirmed facts")
    lines.append("")
    if facts:
        lines.append(
            "| 维度 | 字段 | 值 | 来源 |"
            if zh
            else "| Dimension | Field | Value | Source |"
        )
        lines.append("|---|---|---|---|")
        for fact in facts:
            lines.append(
                f"| {fact['dimension']} | {fact['field']} | {fact['value']} | `{fact['source']}` |"
            )
    else:
        lines.append("_没有采集到已确认事实。_" if zh else "_No confirmed facts were collected._")
    lines.append("")
    lines.append(
        "## 推断（派生解读，未经独立验证）"
        if zh
        else "## Inferences (derived, not independently verified)"
    )
    lines.append("")
    if inferences:
        lines.append(
            "| 维度 | 推断 | 依据 |" if zh else "| Dimension | Inference | Basis |"
        )
        lines.append("|---|---|---|")
        for item in inferences:
            lines.append(
                f"| {item['dimension']} | {item['inference']} | `{item['basis']}` |"
            )
    else:
        lines.append("_没有推断项。_" if zh else "_No inferences._")
    lines.append("")
    lines.append("## 未能确认" if zh else "## 未能确认 / Unverified")
    lines.append("")
    if unverified:
        for item in unverified:
            lines.append(f"- {_cell(item, lang)}")
    else:
        lines.append(
            "_无：所有请求的维度都返回了干净结果。_"
            if zh
            else "_None: every requested dimension returned a clean result._"
        )
    lines.append("")
    lines.append("## 摘要" if zh else "## Summary")
    lines.append("")
    if zh:
        lines.append(
            f"- 维度：共 {len(DIMENSIONS)} 个（ok {summary['ok']} / partial {summary['partial']} "
            f"/ error {summary['error']} / skipped {summary['skipped']}）"
        )
        lines.append(f"- 已确认事实：{len(facts)}")
        lines.append(f"- 推断：{len(inferences)}")
        lines.append(f"- 未能确认项：{len(unverified)}")
        lines.append(f"- 采集错误：{len(data.get('errors') or [])}")
    else:
        lines.append(
            f"- Dimensions: {len(DIMENSIONS)} total - {summary['ok']} ok, "
            f"{summary['partial']} partial, {summary['error']} error, "
            f"{summary['skipped']} skipped"
        )
        lines.append(f"- Confirmed facts: {len(facts)}")
        lines.append(f"- Inferences: {len(inferences)}")
        lines.append(f"- Unverified items: {len(unverified)}")
        lines.append(f"- Collection errors: {len(data.get('errors') or [])}")
    lines.append("")
    return "\n".join(lines)
