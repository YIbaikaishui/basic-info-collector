"""
网站信息收集模块
获取网站基本信息、联系信息、服务器信息等
"""

import re
from typing import Dict, Any

import requests

from .utils import normalize_url, normalize_domain


def get_basic_info(url: str) -> Dict[str, Any]:
    """
    获取网站基本信息（状态码、标题、描述、关键词）

    Args:
        url: 网站URL

    Returns:
        包含基本信息的字典
    """
    url = normalize_url(url)
    result = {
        "url": url,
        "status_code": None,
        "title": "",
        "description": "",
        "keywords": "",
    }

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10, verify=False)
        result["status_code"] = response.status_code

        if response.status_code == 200:
            html = response.text

            # 提取标题
            title_match = re.search(r"<title[^>]*>([^<]+)</title>", html, re.IGNORECASE)
            if title_match:
                result["title"] = title_match.group(1).strip()

            # 提取描述
            desc_match = re.search(
                r'<meta[^>]*name=["\']description["\'][^>]*content=["\']([^"\']+)["\']',
                html,
                re.IGNORECASE,
            )
            if not desc_match:
                desc_match = re.search(
                    r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']description["\']',
                    html,
                    re.IGNORECASE,
                )
            if desc_match:
                result["description"] = desc_match.group(1).strip()

            # 提取关键词
            kw_match = re.search(
                r'<meta[^>]*name=["\']keywords["\'][^>]*content=["\']([^"\']+)["\']',
                html,
                re.IGNORECASE,
            )
            if not kw_match:
                kw_match = re.search(
                    r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']keywords["\']',
                    html,
                    re.IGNORECASE,
                )
            if kw_match:
                result["keywords"] = kw_match.group(1).strip()

    except requests.RequestException as e:
        result["error"] = str(e)

    return result


def get_contact_info(url: str) -> Dict[str, Any]:
    """
    获取网站联系信息（邮箱、电话、地址）

    Args:
        url: 网站URL

    Returns:
        包含联系信息的字典
    """
    url = normalize_url(url)
    result = {"url": url, "emails": [], "phones": [], "addresses": []}

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10, verify=False)

        if response.status_code == 200:
            html = response.text.lower()

            # 提取邮箱
            email_pattern = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
            emails = re.findall(email_pattern, html)
            result["emails"] = list(set(emails))[:10]  # 去重，限制10个

            # 提取电话
            phone_pattern = r"(?:\+?86)?1[3-9]\d{9}|(?:010|020|021|022|023|024|025|027|028|029)\d{7,8}"
            phones = re.findall(phone_pattern, html)
            result["phones"] = list(set(phones))[:10]

            # 提取地址（简单匹配）
            address_pattern = r"(?:地址|address)[：:]\s*([^\n<]{10,50})"
            addresses = re.findall(address_pattern, html)
            result["addresses"] = addresses[:5]

    except requests.RequestException as e:
        result["error"] = str(e)

    return result


def get_robots_txt(url: str) -> Dict[str, Any]:
    """
    获取robots.txt内容

    Args:
        url: 网站URL

    Returns:
        包含robots.txt信息的字典
    """
    url = normalize_url(url)
    result = {"url": url, "exists": False, "content": ""}

    try:
        parsed = requests.utils.urlparse(url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(robots_url, headers=headers, timeout=10, verify=False)

        if response.status_code == 200:
            result["exists"] = True
            result["content"] = response.text[:2000]  # 限制长度

    except requests.RequestException:
        pass

    return result


def get_server_info(url: str) -> Dict[str, Any]:
    """
    获取服务器信息（服务器类型、X-Powered-By等）

    Args:
        url: 网站URL

    Returns:
        包含服务器信息的字典
    """
    url = normalize_url(url)
    result = {
        "url": url,
        "server": "",
        "powered_by": "",
        "content_type": "",
        "connection": "",
    }

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10, verify=False)

        result["server"] = response.headers.get("Server", "")
        result["powered_by"] = response.headers.get("X-Powered-By", "")
        result["content_type"] = response.headers.get("Content-Type", "")
        result["connection"] = response.headers.get("Connection", "")

    except requests.RequestException as e:
        result["error"] = str(e)

    return result


def collect_website(url: str) -> Dict[str, Any]:
    """
    收集网站综合信息

    Args:
        url: 网站URL

    Returns:
        包含所有网站信息的字典
    """
    domain = normalize_domain(url)

    return {
        "domain": domain,
        "basic": get_basic_info(url),
        "contact": get_contact_info(url),
        "robots": get_robots_txt(url),
        "server": get_server_info(url),
    }
