"""
共享工具函数
"""

import re
from typing import Any


def format_field(field: Any) -> str:
    """格式化字段，处理None和列表类型"""
    if field is None:
        return ""
    if isinstance(field, list):
        return ", ".join(str(item) for item in field)
    return str(field)


def format_date(date_field: Any) -> str:
    """格式化日期字段"""
    if date_field is None:
        return ""
    if isinstance(date_field, list):
        return format_field(date_field[0]) if date_field else ""
    return format_field(date_field)


def normalize_url(url: str) -> str:
    """标准化URL，确保有协议前缀"""
    url = url.strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def normalize_domain(domain: str) -> str:
    """标准化域名，移除协议前缀"""
    domain = domain.strip()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.rstrip("/")
    return domain
