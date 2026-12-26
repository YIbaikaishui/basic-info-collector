"""
手机号信息收集模块

注意：手机号主要从网站HTML中提取（使用 website.get_contact_info）
这里提供额外的手机号处理功能
"""

import re
from typing import Dict, Any, List

from .website import get_contact_info


def extract_phones_from_text(text: str) -> List[str]:
    """
    从文本中提取手机号

    Args:
        text: 文本内容

    Returns:
        手机号列表
    """
    if not text:
        return []

    # 中国手机号正则
    phone_pattern = r"(?:\+?86)?1[3-9]\d{9}"
    phones = re.findall(phone_pattern, text)

    # 固话正则
    landline_pattern = r"(?:010|020|021|022|023|024|025|027|028|029)\d{7,8}"
    landlines = re.findall(landline_pattern, text)

    return list(set(phones + landlines))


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


def validate_phone(phone: str) -> Dict[str, Any]:
    """
    验证手机号格式

    Args:
        phone: 手机号

    Returns:
        验证结果
    """
    phone = phone.strip()

    # 中国手机号
    mobile_pattern = r"^1[3-9]\d{9}$"
    if re.match(mobile_pattern, phone):
        return {"phone": phone, "type": "mobile", "valid": True}

    # 固话
    landline_pattern = r"^(?:010|020|021|022|023|024|025|027|028|029)\d{7,8}$"
    if re.match(landline_pattern, phone):
        return {"phone": phone, "type": "landline", "valid": True}

    return {"phone": phone, "type": "unknown", "valid": False}


def collect_phone(url: str) -> Dict[str, Any]:
    """
    收集网站中的手机号信息

    Args:
        url: 网站URL

    Returns:
        手机号信息字典
    """
    return extract_phones_from_url(url)
