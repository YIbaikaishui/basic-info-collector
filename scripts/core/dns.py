"""
DNS 记录采集（基于 DNS-over-HTTPS，无需额外依赖）

选 DoH 而不是 dnspython 的原因：
- 不用给用户再加一个依赖；
- 返回结构化 JSON，字段稳定，好测；
- 走 443，本地网络环境里比 UDP 53 更容易通。
  某些代理/隧道环境会把系统 resolver 的 A 记录改写成 fake-IP（198.18.0.x），
  直接查系统 DNS 会拿到假地址，DoH 不受影响。

两个解析器互为备份：Cloudflare 优先，Google 兜底。
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional

from .http import FetchResult, fetch_json
from .utils import domain_from_url

DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME")

# 常见邮件服务商特征，用于把 MX 记录翻译成人能读的结论
MX_PROVIDERS = (
    ("google", "Google Workspace"),
    ("outlook", "Microsoft 365"),
    ("office365", "Microsoft 365"),
    ("mxrecord", "Microsoft 365"),
    ("qq.com", "腾讯企业邮"),
    ("tencent", "腾讯企业邮"),
    ("aliyun", "阿里云邮"),
    ("alimail", "阿里云邮"),
    ("netease", "网易企业邮"),
    ("163.com", "网易"),
    ("126.com", "网易"),
    ("cloudflare", "Cloudflare Email Routing"),
    ("mailgun", "Mailgun"),
    ("sendgrid", "SendGrid"),
    ("amazonses", "Amazon SES"),
    ("yandex", "Yandex Mail"),
    ("zoho", "Zoho Mail"),
    ("protonmail", "Proton Mail"),
)

# SPF 里 all 令牌的解读
SPF_NOTES = {
    "-all": "严格拒绝未授权发信（最强策略）",
    "~all": "软失败，可疑邮件进垃圾箱",
    "?all": "中性，不做判断",
    "+all": "允许任意主机发信（等于没有防护）",
}

# NS 特征 -> 托管商
NS_PROVIDERS = (
    ("cloudflare", "Cloudflare"),
    ("awsdns", "AWS Route53"),
    ("azure-dns", "Azure DNS"),
    ("dnspod", "DNSPod"),
    ("alidns", "阿里云 DNS"),
    ("huaweicloud", "华为云 DNS"),
    ("gcore", "Gcore"),
)


def _query(name: str, rtype: str, endpoints: Iterable[str] = DOH_ENDPOINTS) -> Dict[str, Any]:
    """
    查一条记录，返回 ``{"ok", "answers", "status", "source", "error"}``。

    DoH 的 Status=3 表示 NXDOMAIN，属于"查无此记录"而非错误。
    """
    last_error = ""
    for endpoint in endpoints:
        result: FetchResult = fetch_json(
            endpoint,
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=8,
            rate_key="doh",
        )
        payload = result.json()
        if not isinstance(payload, dict):
            last_error = result.error or f"HTTP {result.status or 'n/a'}"
            continue

        status = payload.get("Status")
        answers = payload.get("Answer") or []
        return {
            "ok": status == 0,
            "status": status,
            "answers": answers,
            "source": endpoint,
            "error": "" if status == 0 else str(payload.get("Comment") or f"DNS status {status}"),
        }
    return {"ok": False, "status": None, "answers": [], "source": "", "error": last_error}


def _clean_txt(value: str) -> str:
    """DoH 返回的 TXT 自带引号，去壳。"""
    return value.strip().strip('"').replace('" "', "")


def _answer_values(query: Dict[str, Any], rtype: str) -> List[str]:
    if not query["ok"]:
        return []
    raw = [str(item.get("data", "")).strip() for item in query["answers"]]
    if rtype == "TXT":
        return [_clean_txt(item) for item in raw]
    return raw


def _records(name: str, rtype: str) -> List[str]:
    """取某类型记录的 data 字段列表。"""
    query = _query(name, rtype)
    return _answer_values(query, rtype)


def _mx_summary(mx_records: List[str]) -> List[Dict[str, str]]:
    parsed: List[Dict[str, str]] = []
    for record in mx_records:
        parts = record.split()
        if len(parts) == 2:
            priority, host = parts[0], parts[1]
        else:  # 形如 "0 ." 的空 MX
            priority, host = "", record
        provider = ""
        lowered = host.lower()
        for needle, label in MX_PROVIDERS:
            if needle in lowered:
                provider = label
                break
        parsed.append({"priority": priority, "host": host, "provider": provider})
    return parsed


def analyze_spf(txt_records: List[str]) -> Dict[str, Any]:
    """从 TXT 里找 SPF，并解读 all 策略。"""
    for record in txt_records:
        if not record.lower().startswith("v=spf1"):
            continue
        tokens = record.split()
        policy = ""
        notes = []
        includes = []
        for token in tokens:
            lowered = token.lower()
            if lowered in SPF_NOTES:
                policy = lowered
                notes.append(SPF_NOTES[lowered])
            elif lowered.startswith("include:"):
                includes.append(token.split(":", 1)[1])
        if includes:
            notes.append(f"授权 {len(includes)} 个第三方发信源")
        return {
            "present": True,
            "record": record,
            "policy": policy or None,
            "notes": notes,
            "include_count": len(includes),
            "includes": includes,
        }
    return {
        "present": False,
        "record": None,
        "policy": None,
        "notes": [],
        "include_count": 0,
        "includes": [],
    }


def analyze_dmarc(domain: str) -> Dict[str, Any]:
    """查 ``_dmarc.<domain>`` 的 TXT。"""
    txt = _records(f"_dmarc.{domain}", "TXT")
    for record in txt:
        if not record.lower().startswith("v=dmarc1"):
            continue
        policy_match = re.search(r"\bp=(\w+)", record, re.IGNORECASE)
        pct_match = re.search(r"\bpct=(\d+)", record, re.IGNORECASE)
        rua_match = re.search(r"\brua=([^;\s]+)", record, re.IGNORECASE)
        return {
            "present": True,
            "record": record,
            "policy": policy_match.group(1).lower() if policy_match else None,
            "pct": int(pct_match.group(1)) if pct_match else None,
            "report_uri": rua_match.group(1) if rua_match else None,
        }
    return {
        "present": False,
        "record": None,
        "policy": None,
        "pct": None,
        "report_uri": None,
    }


def probe_dkim(domain: str, selectors: Iterable[str] = ("default", "google", "s1", "s2")) -> List[str]:
    """
    探测常见 DKIM selector（可选能力）。

    DKIM 的 selector 无法枚举，只能试几个最常见的；命中才返回，
    没命中不代表没有 DKIM，所以默认不在主流程里跑。
    """
    found = []
    for selector in selectors:
        records = _records(f"{selector}._domainkey.{domain}", "TXT")
        if any("v=dkim1" in record.lower() for record in records):
            found.append(selector)
    return found


def collect_dns(target: str, with_dkim: bool = False) -> Dict[str, Any]:
    """
    收集 DNS 记录与邮件安全线索。

    7 条 DoH 查询并发发出，避免串行等待拖到十几秒。

    Args:
        target: 域名或 URL
        with_dkim: 是否额外探测常见 DKIM selector（多 4 次查询）

    Returns:
        统一结构，失败的分组给出空值而不是抛异常
    """
    domain = domain_from_url(target)
    result: Dict[str, Any] = {
        "domain": domain,
        "records": {rtype: [] for rtype in RECORD_TYPES},
        "record_counts": {rtype: 0 for rtype in RECORD_TYPES},
        "errors": [],
        "spf": analyze_spf([]),
        "dmarc": analyze_dmarc_empty(),
        "dkim_selectors": [],
        "mx": [],
        "email_provider": None,
        "ns_provider": None,
        "records_source": None,
    }

    if not domain:
        result["errors"].append("empty domain")
        return result

    with ThreadPoolExecutor(max_workers=7) as pool:
        futures = {rtype: pool.submit(_query, domain, rtype) for rtype in RECORD_TYPES}
        dmarc_future = pool.submit(_records, f"_dmarc.{domain}", "TXT")
        queries = {rtype: future.result() for rtype, future in futures.items()}
        dmarc_txt = dmarc_future.result()

    for rtype, query in queries.items():
        values = _answer_values(query, rtype)
        if rtype == "CNAME":
            values = values[:1]  # 顶点域名通常没有 CNAME，有一条就够
        if query["ok"] and query["source"]:
            result["records_source"] = result["records_source"] or query["source"]
        if query["error"] and query["status"] != 3:  # 3 = NXDOMAIN，属正常空结果
            result["errors"].append(f"{rtype}: {query['error']}")
        result["records"][rtype] = values
        result["record_counts"][rtype] = len(values)

    txt = result["records"].get("TXT") or []
    result["spf"] = analyze_spf(txt)

    for record in dmarc_txt:
        if record.lower().startswith("v=dmarc1"):
            policy_match = re.search(r"\bp=(\w+)", record, re.IGNORECASE)
            pct_match = re.search(r"\bpct=(\d+)", record, re.IGNORECASE)
            rua_match = re.search(r"\brua=([^;\s]+)", record, re.IGNORECASE)
            result["dmarc"] = {
                "present": True,
                "record": record,
                "policy": policy_match.group(1).lower() if policy_match else None,
                "pct": int(pct_match.group(1)) if pct_match else None,
                "report_uri": rua_match.group(1) if rua_match else None,
            }

    mx_list = _mx_summary(result["records"].get("MX") or [])
    result["mx"] = mx_list
    providers = [item["provider"] for item in mx_list if item["provider"]]
    result["email_provider"] = providers[0] if providers else None

    ns = " ".join(n.lower() for n in (result["records"].get("NS") or []))
    for needle, label in NS_PROVIDERS:
        if needle in ns:
            result["ns_provider"] = label
            break

    if with_dkim:
        result["dkim_selectors"] = probe_dkim(domain)

    return result


def empty_dns(domain: str, error: str = "") -> Dict[str, Any]:
    """
    不发任何查询的空结构。

    ``--no-enrich`` 时用这个占位：外部维度"空但结构完整"，
    调用方可以照常读 ``records["A"]``，不用到处判 None。
    """
    return {
        "domain": domain,
        "records": {rtype: [] for rtype in RECORD_TYPES},
        "record_counts": {rtype: 0 for rtype in RECORD_TYPES},
        "errors": [error] if error else [],
        "spf": analyze_spf([]),
        "dmarc": analyze_dmarc_empty(),
        "dkim_selectors": [],
        "mx": [],
        "email_provider": None,
        "ns_provider": None,
        "records_source": None,
    }


def analyze_dmarc_empty() -> Dict[str, Any]:
    """没有 DMARC 时的默认结构，供占位与测试复用。"""
    return {
        "present": False,
        "record": None,
        "policy": None,
        "pct": None,
        "report_uri": None,
    }


def lookup_records(domain: str, rtype: str) -> List[str]:
    """供 IP/TLS 模块复用：查单个类型。"""
    return _records(domain, rtype)


def first_ip(domain: str) -> Optional[str]:
    """解析主域名第一个 A 记录，拿不到返回 None。"""
    records = lookup_records(domain, "A")
    return records[0] if records else None
