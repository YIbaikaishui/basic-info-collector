"""
手机号信息收集模块

注意：手机号主要从网站HTML中提取（使用 website.get_contact_info）
这里提供额外的手机号处理功能；提取与归一化逻辑统一复用 ``contacts``，
避免两套正则产生不一致的结果。
"""

import re
from typing import Dict, Any, List

from . import contacts
from .website import get_contact_info


def extract_phones_from_text(text: str) -> List[str]:
    """
    从文本中提取手机号/固话（复用 contacts 的统一正则与归一化）

    Args:
        text: 文本内容

    Returns:
        归一化后的号码列表：手机号 11 位，固话为区号+号码的纯数字
    """
    if not text:
        return []
    return contacts.extract_phones(text)


def extract_phones_from_url(url: str) -> Dict[str, Any]:
    """
    从网页中提取手机号

    Args:
        url: 网站URL

    Returns:
        包含手机号信息的字典：``url`` / ``phones`` / ``count`` 保留，
        追加 ``ok`` / ``error``——抓取失败时 ``ok: false`` 且 ``error`` 非空，
        不会把"没抓到页面"伪装成"页面上没有手机号"。
    """
    contact_info = get_contact_info(url)
    phones = list(contact_info.get("phones", [])) if contact_info.get("ok") else []
    return {
        "url": url,
        "phones": phones,
        "count": len(phones),
        "ok": bool(contact_info.get("ok")),
        "error": contact_info.get("error"),
    }


def _normalize_phone_input(phone: str) -> str:
    normalized = re.sub(r"[\s-]", "", phone or "")
    if normalized.startswith("+86"):
        normalized = normalized[3:]
    elif normalized.startswith("86") and len(normalized) == 13 and normalized[2] == "1":
        normalized = normalized[2:]
    return normalized


def validate_phone(phone: str) -> Dict[str, Any]:
    """
    验证手机号 / 固话格式

    Args:
        phone: 手机号（支持 +86/86 前缀与空格、连字符分隔）

    Returns:
        验证结果；合法时 ``phone`` 为归一化后的纯数字
    """
    raw = (phone or "").strip()
    normalized = _normalize_phone_input(raw)

    # 中国大陆手机号
    if re.fullmatch(r"1[3-9]\d{9}", normalized):
        return {"phone": normalized, "type": "mobile", "valid": True}

    # 固话：3/4 位区号（010、02X、0[3-9]XX）+ 7-8 位号码
    if re.fullmatch(r"0(?:10|2\d|[3-9]\d{2})\d{7,8}", normalized):
        return {"phone": normalized, "type": "landline", "valid": True}

    return {"phone": raw, "type": "unknown", "valid": False}


def collect_phone(url: str) -> Dict[str, Any]:
    """
    收集网站中的手机号信息

    Args:
        url: 网站URL

    Returns:
        手机号信息字典
    """
    return extract_phones_from_url(url)
