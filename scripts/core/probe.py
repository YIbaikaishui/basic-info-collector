"""
第三方账号存在性探测（只查公开信息）

设计原则：
- 只发匿名 GET，不登录、不带 cookie、不绕验证码；
- 每个平台单独降级：拿不到明确信号就返回 ``unknown`` 并写明原因，
  绝不把"被拦了"伪装成"不存在"；
- 格式校验统一走 ``validate_username``：``collect account`` 与 ``--probe``
  共用同一套规则，避免"格式校验说有效、探测说 invalid"的分裂；
- 结果是可选的补充维度：``collect account`` 原有的 platform/username/validated
  字段保持不动，探测结果放在 ``probe`` 里。

各平台信号说明：
- github：REST API 200/404，最干净；
- zhihu：``/api/v4/members/<token>`` 200 存在；HTTP 500 只有响应体明确给出
  "用户不存在"业务码/消息时才判为不存在，空 body 或普通 500 一律 unknown；
- bilibili：``/x/web-interface/card?mid=<uid>``，code=0 存在、-404 不存在、
  其他（-412 风控等）unknown；用户名要先转 UID 才能用；
- juejin：网页是前端渲染的空壳，任何 ID 都返回 200，
  匿名接口也统一返回空用户，**没有可用的存在性信号**，只做格式校验并标 unknown；
- weibo：匿名访问会被 passport 跳转/432 拦截，拿不到稳定信号，
  不发无法稳定判读的请求，只做格式校验并标 ``no-public-signal`` / unknown。
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, Optional

from .http import fetch_json

GITHUB_API = "https://api.github.com/users/{username}"
ZHIHU_API = "https://www.zhihu.com/api/v4/members/{token}"
BILI_CARD_API = "https://api.bilibili.com/x/web-interface/card?mid={uid}"
JUEJIN_URL = "https://juejin.cn/user/{uid}"
WEIBO_URL = "https://weibo.com/{uid}"
ZHIHU_PEOPLE_URL = "https://www.zhihu.com/people/{token}"

# GitHub 用户名：1-39 位，字母数字或单个连字符，不能以连字符开头/结尾，不能连续连字符
GITHUB_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
# 知乎 token：非空，不含空白与斜杠
ZHIHU_TOKEN_RE = re.compile(r"^[^\s/]+$")
# bilibili / juejin / weibo：数字 UID
UID_RE = re.compile(r"^\d{1,19}$")

# 向后兼容的旧别名
USERNAME_RE = GITHUB_USERNAME_RE


def normalize_platform(platform: str) -> str:
    aliases = {
        "b站": "bilibili",
        "哔哩哔哩": "bilibili",
        "juejin.cn": "juejin",
        "掘金": "juejin",
        "zhihu.com": "zhihu",
        "知乎": "zhihu",
        "weibo.com": "weibo",
        "微博": "weibo",
        "gh": "github",
    }
    key = (platform or "").strip().lower()
    return aliases.get(key, key)


def validate_username(platform: str, username: str) -> Dict[str, Any]:
    """
    统一的账号格式校验（不联网）。

    先 ``normalize_platform``；受支持平台按各自真实规则校验：
    github 用户名规则、zhihu token 无空白/斜杠、bilibili/juejin/weibo 数字 UID。
    未知平台返回 ``validated: False`` 且 ``validation_error: "unsupported platform"``。

    Returns:
        ``{"platform", "username", "validated": bool, "validation_error": str | None}``
    """
    key = normalize_platform(platform)
    value = username if isinstance(username, str) else ""
    result: Dict[str, Any] = {
        "platform": key,
        "username": username,
        "validated": False,
        "validation_error": None,
    }
    if key not in PROBES:
        result["validation_error"] = "unsupported platform"
        return result
    if key == "github":
        if GITHUB_USERNAME_RE.match(value):
            result["validated"] = True
        else:
            result["validation_error"] = (
                "invalid github username: 1-39 chars, letters/digits/single hyphens, "
                "cannot start or end with a hyphen"
            )
    elif key == "zhihu":
        if ZHIHU_TOKEN_RE.match(value):
            result["validated"] = True
        else:
            result["validation_error"] = "invalid zhihu token: must be non-empty without whitespace or '/'"
    else:
        if UID_RE.match(value):
            result["validated"] = True
        else:
            result["validation_error"] = (
                f"invalid {key} username: numeric uid required, e.g. 1234567890"
            )
    return result


def _result(platform: str, username: str, url: Optional[str]) -> Dict[str, Any]:
    return {
        "platform": platform,
        "username": username,
        "profile_url": url,
        "exists": None,
        "signal": "unknown",
        "checked": False,
        "error": None,
        "profile": {},
    }


def _invalid(out: Dict[str, Any], validation: Dict[str, Any]) -> Dict[str, Any]:
    out["error"] = validation.get("validation_error") or "invalid username format"
    out["signal"] = "invalid"
    out["checked"] = False
    return out


def probe_github(username: str) -> Dict[str, Any]:
    out = _result("github", username, f"https://github.com/{username}")
    validation = validate_username("github", username)
    if not validation["validated"]:
        return _invalid(out, validation)
    out["checked"] = True
    data = fetch_json(GITHUB_API.format(username=username), rate_key="github", timeout=8)
    if data.status == 404:
        out["exists"] = False
        out["signal"] = "http-404"
        return out
    payload = data.json()
    if data.status == 200 and isinstance(payload, dict) and payload.get("login"):
        out["exists"] = True
        out["signal"] = "http-200"
        out["profile"] = {
            "name": payload.get("name"),
            "company": payload.get("company"),
            "location": payload.get("location"),
            "bio": payload.get("bio"),
            "public_repos": payload.get("public_repos"),
            "followers": payload.get("followers"),
            "created_at": payload.get("created_at"),
            "avatar_url": payload.get("avatar_url"),
            "html_url": payload.get("html_url"),
        }
        return out
    # 403 通常是匿名额度耗尽；429 是限速
    out["error"] = data.error or f"HTTP {data.status or 'n/a'}"
    if data.status in (403, 429):
        out["signal"] = "rate-limited"
    return out


def _zhihu_explicit_not_found(payload: Any) -> bool:
    """仅当知乎响应体明确表达"用户不存在"时返回 True。"""
    if not isinstance(payload, dict):
        return False
    error = payload.get("error")
    objects = []
    if isinstance(error, dict):
        objects.append(error)
    objects.append(payload)
    for obj in objects:
        code = obj.get("code")
        if code in (404, "404"):
            return True
        for field in ("message", "msg", "error"):
            text = obj.get(field)
            if isinstance(text, str):
                lowered = text.lower()
                if "用户不存在" in text or "not found" in lowered or "notfound" in lowered:
                    return True
        name = obj.get("name")
        if isinstance(name, str) and name.lower() in ("notfound", "not_found"):
            return True
    return False


def probe_zhihu(token: str) -> Dict[str, Any]:
    out = _result("zhihu", token, ZHIHU_PEOPLE_URL.format(token=token))
    validation = validate_username("zhihu", token)
    if not validation["validated"]:
        return _invalid(out, validation)
    out["checked"] = True
    data = fetch_json(ZHIHU_API.format(token=token), timeout=8)
    payload = data.json()
    if data.status == 200 and isinstance(payload, dict) and payload.get("id"):
        out["exists"] = True
        out["signal"] = "http-200"
        out["profile"] = {
            "name": payload.get("name"),
            "headline": payload.get("headline"),
            "follower_count": payload.get("follower_count"),
            "answer_count": payload.get("answer_count"),
            "articles_count": payload.get("articles_count"),
            "url_token": payload.get("url_token"),
        }
        return out
    if data.status == 500:
        # 知乎对"查无此人"可能返回 HTTP 500 + 业务错误体；
        # 只有响应体明确给出"用户不存在"业务码/消息才判不存在，其余一律 unknown。
        if _zhihu_explicit_not_found(payload):
            out["exists"] = False
            out["signal"] = "api-500"
            return out
        out["exists"] = None
        out["signal"] = "http-500"
        out["error"] = "HTTP 500 without an explicit user-not-found payload"
        return out
    out["error"] = data.error or f"HTTP {data.status or 'n/a'}"
    if data.status in (403, 412):
        out["signal"] = "blocked"
    return out


_BILI_UID_CACHE: Dict[str, Optional[str]] = {}


def resolve_bilibili_uid(username: str) -> Optional[str]:
    """
    把 bilibili 用户名转成 UID。

    官方匿名搜索接口当前对未带风控签名的请求一律 -412，
    所以这里只做缓存 + 直接返回数字 UID；用户名形式会如实标成无法解析。
    """
    if username in _BILI_UID_CACHE:
        return _BILI_UID_CACHE[username]
    uid = username if UID_RE.match(username or "") else None
    _BILI_UID_CACHE[username] = uid
    return uid


def probe_bilibili(username: str) -> Dict[str, Any]:
    uid = resolve_bilibili_uid(username)
    out = _result(
        "bilibili",
        username,
        f"https://space.bilibili.com/{uid}" if uid else None,
    )
    validation = validate_username("bilibili", username)
    if not validation["validated"]:
        out["error"] = (
            "need numeric UID; anonymous username search is blocked (-412), "
            "cannot resolve without a signed request"
        )
        out["signal"] = "invalid"
        out["checked"] = False
        return out
    out["checked"] = True
    payload = None
    for attempt in range(2):
        data = fetch_json(BILI_CARD_API.format(uid=uid), timeout=8, rate_key="bilibili")
        payload = data.json()
        if not isinstance(payload, dict) or payload.get("code") != -352:
            break
        # -352 是 B 站风控的临时拦截，隔一秒重试一次已经很有效
        time.sleep(1)
    if not isinstance(payload, dict):
        out["error"] = data.error or f"HTTP {data.status or 'n/a'}"
        return out
    code = payload.get("code")
    if code == 0:
        card = (payload.get("data") or {}).get("card") or {}
        out["exists"] = True
        out["signal"] = "code-0"
        out["profile"] = {
            "name": card.get("name"),
            "sign": card.get("sign"),
            "fans": card.get("fans"),
            "level": card.get("level_info", {}).get("current_level") if isinstance(card.get("level_info"), dict) else None,
            "official": (card.get("Official") or {}).get("title")
            if isinstance(card.get("Official"), dict)
            else None,
        }
        return out
    if code == -404:
        out["exists"] = False
        out["signal"] = "code--404"
        return out
    out["error"] = payload.get("message") or f"api code {code}"
    if code in (-412, -352):
        out["signal"] = "blocked"
    return out


def probe_juejin(username: str) -> Dict[str, Any]:
    out = _result("juejin", username, None)
    validation = validate_username("juejin", username)
    if not validation["validated"]:
        out["error"] = validation["validation_error"]
        out["signal"] = "invalid"
        return out
    out["profile_url"] = JUEJIN_URL.format(uid=username)
    # 网页是 SPA 空壳，匿名接口返回空用户 —— 没有可信信号，如实标 unknown
    out["error"] = (
        "anonymous probes give no existence signal: page is a client-rendered shell "
        "and user_api returns an empty user for any id"
    )
    out["signal"] = "no-public-signal"
    return out


def probe_weibo(username: str) -> Dict[str, Any]:
    out = _result("weibo", username, None)
    validation = validate_username("weibo", username)
    if not validation["validated"]:
        out["error"] = "weibo profile needs numeric uid, e.g. 1234567890"
        out["signal"] = "invalid"
        return out
    out["profile_url"] = WEIBO_URL.format(uid=username)
    # 匿名访问会被 passport 跳转 / HTTP 432 拦截，拿不到稳定信号。
    # 不发无法稳定判读的请求，诚实降级为 unknown。
    out["checked"] = False
    out["exists"] = None
    out["signal"] = "no-public-signal"
    out["error"] = (
        "anonymous weibo probes are blocked (HTTP 432 / passport redirect) "
        "and give no stable existence signal"
    )
    return out


PROBES = {
    "github": probe_github,
    "zhihu": probe_zhihu,
    "bilibili": probe_bilibili,
    "juejin": probe_juejin,
    "weibo": probe_weibo,
}


def supported_platforms() -> list:
    return sorted(PROBES)


def probe_account(platform: str, username: str) -> Dict[str, Any]:
    """
    探测单个平台账号。

    Returns:
        统一结构；不支持/无信号时 ``checked``/``exists`` 如实反映
    """
    key = normalize_platform(platform)
    probe = PROBES.get(key)
    if probe is None:
        out = _result(key or "(empty)", username, None)
        out["signal"] = "unsupported"
        out["error"] = f"unsupported platform; try one of {', '.join(supported_platforms())}"
        return out
    try:
        return probe(username)
    except Exception as exc:  # 兜底：探测失败也不能让命令整体失败
        out = _result(key, username, None)
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out


__all__ = [
    "PROBES",
    "normalize_platform",
    "probe_account",
    "probe_bilibili",
    "probe_github",
    "probe_juejin",
    "probe_weibo",
    "probe_zhihu",
    "supported_platforms",
    "validate_username",
]
