"""
DNS 记录采集（基于 DNS-over-HTTPS，无需额外依赖）

选 DoH 而不是 dnspython 的原因：
- 不用给用户再加一个依赖；
- 返回结构化 JSON，字段稳定，好测；
- 走 443，本地网络环境里比 UDP 53 更容易通。
  某些代理/隧道环境会把系统 resolver 的 A 记录改写成 fake-IP（198.18.0.x），
  直接查系统 DNS 会拿到假地址，DoH 不受影响。

两个解析器互为备份：Cloudflare 优先，Google 兜底。遇到 SERVFAIL / REFUSED /
非 0/3 的 DNS status 时会尝试下一个端点，错误详情标注端点与 DNS status。

邮件安全结论（``mail_security``）是由 SPF / DMARC / MX 字段按确定性规则派生的，
不调用任何模型，也绝不把查询失败当作"没有记录"。
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .http import FetchResult, fetch_json
from .utils import domain_from_url

DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA")

DEFAULT_DKIM_SELECTORS = ("default", "google", "s1", "s2", "selector1", "selector2", "k1")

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

# 计入 RFC 7208 §4.6.4 的 10 次 DNS 查询上限的机制
SPF_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists", "redirect")

MAIL_SECURITY_SCOPE = "public SPF/DMARC/MX records only"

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
    Status 非 0/3（SERVFAIL=2、REFUSED=5 等）或响应不是 JSON 时换下一个端点；
    全部失败时错误详情带端点与 DNS status（不会出现误导性的 ``HTTP 200``）。
    """
    errors: List[str] = []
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
            if result.error:
                errors.append(f"{endpoint}: {result.error}")
            else:
                errors.append(
                    f"{endpoint}: non-JSON response (status={result.status or 'n/a'})"
                )
            continue

        status = payload.get("Status")
        if isinstance(status, str) and status.strip().lstrip("-").isdigit():
            status = int(status)
        if status in (0, 3):
            return {
                "ok": status == 0,
                "status": status,
                "answers": payload.get("Answer") or [],
                "source": endpoint,
                "error": "",
            }
        detail = f"{endpoint}: DNS status {status if status is not None else 'missing'}"
        comment = str(payload.get("Comment") or "").strip()
        if comment:
            detail += f" ({comment})"
        errors.append(detail)
    return {
        "ok": False,
        "status": None,
        "answers": [],
        "source": "",
        "error": "; ".join(errors) or "no DoH endpoint answered",
    }


def _clean_txt(value: str) -> str:
    """
    把 DoH 返回的 TXT 还原成文本。

    TXT 记录可能由多段带引号的字符串拼接而成（``"part1" "part2"``），也可能
    含 ``\\"``、``\\\\``、``\\DDD`` 这类转义；这里按字符扫描正确处理，
    不带引号的原始值原样返回。
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    if '"' not in raw:
        return raw
    out: List[str] = []
    index = 0
    length = len(raw)
    in_quotes = False
    while index < length:
        char = raw[index]
        if char == '"':
            in_quotes = not in_quotes
            index += 1
            continue
        if in_quotes and char == "\\" and index + 1 < length:
            nxt = raw[index + 1]
            if nxt.isdigit() and index + 3 < length and raw[index + 1:index + 4].isdigit():
                out.append(chr(int(raw[index + 1:index + 4])))
                index += 4
                continue
            out.append(nxt)
            index += 2
            continue
        if in_quotes:
            out.append(char)
        index += 1
    return "".join(out)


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


def _host_matches(host: str, needle: str) -> bool:
    """域名后缀边界匹配：``163.com`` 命中 ``mx.163.com``，不命中 ``163.com.evil.example``。"""
    normalized = (host or "").strip().rstrip(".").lower()
    needle = (needle or "").lower()
    if not normalized or not needle or normalized == ".":
        return False
    if "." in needle:
        return normalized == needle or normalized.endswith("." + needle)
    return needle in normalized.split(".")


def _mx_summary(mx_records: List[str]) -> List[Dict[str, Any]]:
    parsed: List[Dict[str, Any]] = []
    for record in mx_records:
        parts = str(record).split()
        if len(parts) >= 2:
            priority, host = parts[0], parts[1]
        else:  # 形如 "0 ." 的空 MX 或缺优先级的异常记录
            priority, host = "", str(record).strip()
        null_mx = host in (".", "")
        provider = ""
        if not null_mx:
            for needle, label in MX_PROVIDERS:
                if _host_matches(host, needle):
                    provider = label
                    break
        parsed.append(
            {
                "priority": priority,
                "host": host,
                "provider": provider,
                "null_mx": null_mx,
            }
        )
    return parsed


# ---- SPF ---------------------------------------------------------------------


def _is_spf_record(record: str) -> bool:
    lowered = str(record or "").strip().lower()
    return lowered == "v=spf1" or lowered.startswith("v=spf1 ") or lowered.startswith("v=spf1\t")


def _spf_empty(records: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "present": False,
        "record": None,
        "policy": None,
        "notes": [],
        "include_count": 0,
        "includes": [],
        "records": list(records or []),
        "valid": False,
        "issues": [],
        "lookup_count": 0,
        "redirect": None,
    }


def analyze_spf(txt_records: List[str]) -> Dict[str, Any]:
    """从 TXT 里找 SPF，深解析 all 策略、记录数量、查询次数与 redirect。"""
    records = [str(item).strip() for item in (txt_records or []) if _is_spf_record(str(item))]
    if not records:
        return _spf_empty()

    record = records[0]
    tokens = record.split()[1:]
    policy = ""
    notes: List[str] = []
    includes: List[str] = []
    redirect: Optional[str] = None
    lookup_count = 0

    for token in tokens:
        lowered = token.lower()
        if lowered in SPF_NOTES:
            if not policy:
                policy = lowered
                notes.append(SPF_NOTES[lowered])
            continue
        if lowered == "all":
            if not policy:
                policy = "+all"
                notes.append(SPF_NOTES["+all"])
            continue
        if lowered.startswith("include:"):
            includes.append(token.split(":", 1)[1])
        if lowered.startswith("redirect="):
            redirect = token.split("=", 1)[1]
        bare = lowered.lstrip("+-~?")
        mechanism = bare.split(":", 1)[0].split("/", 1)[0].split("=", 1)[0]
        if mechanism in SPF_LOOKUP_MECHANISMS:
            lookup_count += 1

    if includes:
        notes.append(f"授权 {len(includes)} 个第三方发信源")

    issues: List[str] = []
    if len(records) > 1:
        issues.append("multiple SPF records found")
    if not policy:
        issues.append("missing all mechanism")
    elif policy == "+all":
        issues.append("permissive +all allows any host to send")
    elif policy == "?all":
        issues.append("neutral ?all makes no assertion")
    if lookup_count > 10:
        issues.append(f"lookup count {lookup_count} exceeds 10")

    valid = len(records) == 1 and bool(policy) and lookup_count <= 10
    return {
        "present": True,
        "record": record,
        "policy": policy or None,
        "notes": notes,
        "include_count": len(includes),
        "includes": includes,
        "records": records,
        "valid": valid,
        "issues": issues,
        "lookup_count": lookup_count,
        "redirect": redirect,
    }


# ---- DMARC -------------------------------------------------------------------


def analyze_dmarc_empty(checked: bool = False, error: Optional[str] = None) -> Dict[str, Any]:
    """没有 DMARC 时的默认结构，供占位与测试复用。"""
    return {
        "present": False,
        "record": None,
        "policy": None,
        "pct": None,
        "report_uri": None,
        "ruf": None,
        "fo": None,
        "adkim": None,
        "aspf": None,
        "sp": None,
        "issues": [],
        "checked": bool(checked),
        "error": error,
    }


def _parse_dmarc_records(txt_records: List[str]) -> Dict[str, Any]:
    """从 ``_dmarc.<domain>`` 的 TXT 列表里解析 DMARC 记录。"""
    matches: List[str] = []
    for item in txt_records or []:
        cleaned = _clean_txt(str(item)).strip()
        if cleaned.lower().startswith("v=dmarc1"):
            matches.append(cleaned)
    out = analyze_dmarc_empty(checked=True)
    if not matches:
        return out

    record = matches[0]
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key and key not in tags:
            tags[key] = value.strip()

    policy = tags.get("p", "").lower() or None
    pct: Optional[int] = None
    issues: List[str] = []
    pct_raw = tags.get("pct")
    if pct_raw is not None:
        if pct_raw.isdigit():
            pct = int(pct_raw)
            if pct > 100:
                issues.append("pct out of range")
        else:
            issues.append(f"invalid pct value: {pct_raw}")
    adkim = tags.get("adkim", "").lower() or None
    aspf = tags.get("aspf", "").lower() or None
    sp = tags.get("sp", "").lower() or None
    if not policy:
        issues.append("missing p tag")
    elif policy not in ("none", "quarantine", "reject"):
        issues.append(f"invalid p value: {policy}")
    if adkim and adkim not in ("s", "r"):
        issues.append(f"invalid adkim value: {adkim}")
    if aspf and aspf not in ("s", "r"):
        issues.append(f"invalid aspf value: {aspf}")
    if sp and sp not in ("none", "quarantine", "reject"):
        issues.append(f"invalid sp value: {sp}")
    if "rua" not in tags:
        issues.append("no rua tag (aggregate reports not requested)")
    if len(matches) > 1:
        issues.append("multiple DMARC records found")

    out.update(
        {
            "present": True,
            "record": record,
            "policy": policy,
            "pct": pct,
            "report_uri": tags.get("rua") or None,
            "ruf": tags.get("ruf") or None,
            "fo": tags.get("fo") or None,
            "adkim": adkim,
            "aspf": aspf,
            "sp": sp,
            "issues": issues,
            "checked": True,
            "error": None,
        }
    )
    return out


def _dmarc_from_query(query: Dict[str, Any]) -> Dict[str, Any]:
    status = query.get("status")
    if status == 3:
        # _dmarc.<domain> 不存在：查询成功、确认没有记录
        return analyze_dmarc_empty(checked=True)
    if not query.get("ok"):
        return analyze_dmarc_empty(
            checked=False,
            error=query.get("error") or f"DNS status {status if status is not None else 'missing'}",
        )
    return _parse_dmarc_records(_answer_values(query, "TXT"))


def analyze_dmarc(domain: str) -> Dict[str, Any]:
    """查 ``_dmarc.<domain>`` 的 TXT 并解析；失败时 ``checked: false`` + ``error``。"""
    return _dmarc_from_query(_query(f"_dmarc.{domain}", "TXT"))


# ---- DKIM --------------------------------------------------------------------


def probe_dkim_with_errors(
    domain: str, selectors: Optional[Iterable[str]] = None
) -> Dict[str, List[str]]:
    """
    探测常见 DKIM selector，返回 ``{"selectors": 命中列表, "errors": 查询错误}``。

    DKIM 的 selector 无法枚举，只能试几个常见的；命中才返回，
    没命中不代表没有 DKIM。Selector 查询失败只记录在 ``errors``，不算"未命中"。
    """
    chosen = tuple(selectors) if selectors is not None else DEFAULT_DKIM_SELECTORS
    found: List[str] = []
    errors: List[str] = []
    for selector in chosen:
        query = _query(f"{selector}._domainkey.{domain}", "TXT")
        status = query.get("status")
        if not query.get("ok"):
            if status != 3 and query.get("error"):
                errors.append(f"{selector}: {query['error']}")
            continue
        records = _answer_values(query, "TXT")
        if any("v=dkim1" in record.lower() for record in records):
            found.append(selector)
    return {"selectors": found, "errors": errors}


def probe_dkim(
    domain: str, selectors: Iterable[str] = DEFAULT_DKIM_SELECTORS
) -> List[str]:
    """探测常见 DKIM selector（可选能力），只返回命中的 selector 名。"""
    return probe_dkim_with_errors(domain, selectors)["selectors"]


# ---- CAA ---------------------------------------------------------------------


def _parse_caa(records: List[str]) -> List[Dict[str, Any]]:
    """解析 ``flags tag value`` 形式的 CAA 记录；value 去引号。"""
    parsed: List[Dict[str, Any]] = []
    for raw in records or []:
        text = str(raw).strip()
        match = re.match(r"^(\d+)\s+(\S+)\s+(.*)$", text)
        if not match:
            continue
        value = match.group(3).strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1].replace('\\"', '"')
        parsed.append(
            {
                "flags": int(match.group(1)),
                "tag": match.group(2).lower(),
                "value": value,
            }
        )
    return parsed


# ---- 邮件安全结论（确定性规则） ------------------------------------------------


def _build_mail_security(
    spf: Dict[str, Any],
    dmarc: Dict[str, Any],
    mx_list: List[Dict[str, Any]],
    txt_checked: bool,
    mx_checked: bool,
) -> Dict[str, Any]:
    """按固定规则给出 grade / confidence / signals / unknowns；未知绝不当否定。"""
    signals: List[str] = []
    unknowns: List[str] = []

    # SPF
    if not txt_checked:
        spf_state = "unknown"
        unknowns.append("spf: TXT query failed or unavailable")
    elif not spf.get("present"):
        spf_state = "missing"
        signals.append("spf:absent")
    else:
        policy = spf.get("policy")
        valid = bool(spf.get("valid"))
        if policy == "+all":
            spf_state = "weak"
        elif policy == "?all":
            spf_state = "weak"
        elif not valid or not policy:
            spf_state = "neutral"
        else:
            spf_state = "pass"
        signals.append(f"spf:{policy}" if policy else "spf:no-all")
        if not valid:
            signals.append("spf:invalid")
        if len(spf.get("records") or []) > 1:
            signals.append("spf:multiple-records")
        lookup_count = int(spf.get("lookup_count") or 0)
        if lookup_count > 10:
            signals.append(f"spf:lookup-limit-exceeded({lookup_count})")
        if spf.get("redirect"):
            signals.append(f"spf:redirect={spf['redirect']}")

    # DMARC
    if not dmarc.get("checked"):
        dmarc_state = "unknown"
        unknowns.append("dmarc: query failed or unavailable")
    elif not dmarc.get("present"):
        dmarc_state = "missing"
        signals.append("dmarc:absent")
    else:
        policy = dmarc.get("policy")
        if policy in ("reject", "quarantine"):
            dmarc_state = "enforce"
        elif policy == "none":
            dmarc_state = "monitor"
        else:
            dmarc_state = "weak"
        signals.append(f"dmarc:{policy or 'no-policy'}")
        for issue in dmarc.get("issues") or []:
            signals.append(f"dmarc:issue:{issue}")

    # MX
    if not mx_checked:
        mx_state = "unknown"
        unknowns.append("mx: query failed or unavailable")
    elif not mx_list:
        mx_state = "missing"
        signals.append("mx:absent")
    elif all(item.get("null_mx") for item in mx_list):
        mx_state = "null"
        signals.append("mx:null")
    else:
        mx_state = "present"
        signals.append("mx:present")

    if spf_state == "unknown" and dmarc_state == "unknown":
        grade = "unknown"
    else:
        if spf_state == "pass":
            spf_score = 2
        elif spf_state == "weak" and spf.get("policy") == "+all":
            spf_score = -1
        else:
            spf_score = 0
        dmarc_score = 2 if dmarc_state == "enforce" else 0
        if spf_score < 0:
            grade = "weak"
        elif spf_score + dmarc_score >= 4:
            grade = "strong"
        elif spf_score + dmarc_score >= 2:
            grade = "moderate"
        else:
            grade = "weak"

    unknown_count = sum(
        1 for state in (spf_state, dmarc_state, mx_state) if state == "unknown"
    )
    if grade == "unknown":
        confidence = "low"
    elif unknown_count == 0:
        confidence = "high"
    elif unknown_count == 1:
        confidence = "medium"
    else:
        confidence = "low"

    return {
        "grade": grade,
        "confidence": confidence,
        "scope": MAIL_SECURITY_SCOPE,
        "signals": signals,
        "unknowns": unknowns,
    }


def _empty_mail_security(reason: str) -> Dict[str, Any]:
    return {
        "grade": "unknown",
        "confidence": "low",
        "scope": MAIL_SECURITY_SCOPE,
        "signals": [],
        "unknowns": [reason],
    }


# ---- 采集 --------------------------------------------------------------------


def _skeleton(domain: str, error: str = "") -> Dict[str, Any]:
    """完整空结构；``collect_dns`` 与 ``empty_dns`` 共用。"""
    return {
        "domain": domain,
        "records": {rtype: [] for rtype in RECORD_TYPES},
        "record_counts": {rtype: 0 for rtype in RECORD_TYPES},
        "caa": [],
        "errors": [error] if error else [],
        "spf": analyze_spf([]),
        "dmarc": analyze_dmarc_empty(),
        "dkim_selectors": [],
        "dkim_errors": [],
        "mx": [],
        "email_provider": None,
        "ns_provider": None,
        "records_source": None,
        "nxdomain": False,
        "mail_security": _empty_mail_security(error or "not collected"),
    }


def collect_dns(target: str, with_dkim: bool = False) -> Dict[str, Any]:
    """
    收集 DNS 记录与邮件安全线索。

    每种记录类型 + DMARC 各一条 DoH 查询并发发出，避免串行等待拖到十几秒。

    Args:
        target: 域名或 URL
        with_dkim: 是否额外探测常见 DKIM selector（多 7 次查询）

    Returns:
        统一结构，失败的分组给出空值而不是抛异常
    """
    domain = domain_from_url(target)
    result = _skeleton(domain)

    if not domain:
        result["errors"].append("empty domain")
        result["mail_security"] = _empty_mail_security("not collected: empty domain")
        return result

    max_workers = len(RECORD_TYPES) + 1
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {rtype: pool.submit(_query, domain, rtype) for rtype in RECORD_TYPES}
        dmarc_future = pool.submit(_query, f"_dmarc.{domain}", "TXT")
        queries = {rtype: future.result() for rtype, future in futures.items()}
        dmarc_query = dmarc_future.result()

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

    result["caa"] = _parse_caa(result["records"].get("CAA") or [])

    txt = result["records"].get("TXT") or []
    result["spf"] = analyze_spf(txt)

    result["dmarc"] = _dmarc_from_query(dmarc_query)
    if not result["dmarc"]["checked"] and result["dmarc"].get("error"):
        result["errors"].append(f"DMARC: {result['dmarc']['error']}")

    mx_list = _mx_summary(result["records"].get("MX") or [])
    result["mx"] = mx_list
    providers = [item["provider"] for item in mx_list if item["provider"]]
    result["email_provider"] = providers[0] if providers else None

    ns = " ".join(n.lower() for n in (result["records"].get("NS") or []))
    for needle, label in NS_PROVIDERS:
        if needle in ns:
            result["ns_provider"] = label
            break

    result["nxdomain"] = bool(queries) and all(
        query.get("status") == 3 for query in queries.values()
    )

    txt_checked = queries["TXT"].get("status") in (0, 3)
    mx_checked = queries["MX"].get("status") in (0, 3)
    result["mail_security"] = _build_mail_security(
        result["spf"], result["dmarc"], mx_list, txt_checked, mx_checked
    )

    if with_dkim:
        dkim = probe_dkim_with_errors(domain)
        result["dkim_selectors"] = dkim["selectors"]
        result["dkim_errors"] = dkim["errors"]

    return result


def empty_dns(domain: str, error: str = "") -> Dict[str, Any]:
    """
    不发任何查询的空结构。

    ``--no-enrich`` 时用这个占位：外部维度"空但结构完整"，
    调用方可以照常读 ``records["A"]``，不用到处判 None。
    """
    return _skeleton(domain, error)


def lookup_records(domain: str, rtype: str) -> List[str]:
    """供 IP/TLS 模块复用：查单个类型。"""
    return _records(domain, rtype)


def first_ip(domain: str) -> Optional[str]:
    """解析主域名第一个 A 记录，拿不到返回 None。"""
    records = lookup_records(domain, "A")
    return records[0] if records else None


def resolve_ip(domain: str) -> Optional[str]:
    """先查 A 记录，没有再查 AAAA；都没有返回 None。"""
    records = lookup_records(domain, "A")
    if records:
        return records[0]
    records = lookup_records(domain, "AAAA")
    return records[0] if records else None
