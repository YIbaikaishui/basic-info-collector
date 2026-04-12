"""
第三方账号信息记录模块

用于记录和查询各平台账号信息
"""

from typing import Dict, Any


# 常见平台列表
COMMON_PLATFORMS = [
    "github",
    "gitlab",
    "gitee",
    "juejin",
    "zhihu",
    "csdn",
    "简书",
    "微信公众号",
    "微博",
    "小红书",
    "抖音",
    "快手",
    "bilibili",
    "youtube",
    "twitter",
    "facebook",
    "instagram",
    "linkedin",
    "stackoverflow",
    "npm",
    "pypi",
    "dockerhub",
]


def validate_account(platform: str, username: str) -> Dict[str, Any]:
    """
    验证账号格式

    Args:
        platform: 平台名称
        username: 用户名

    Returns:
        验证结果
    """
    if not platform or not username:
        return {"valid": False, "error": "platform and username are required"}

    return {"platform": platform, "username": username, "valid": True}


def format_account(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """
    格式化账号信息

    Args:
        platform: 平台名称
        username: 用户名
        **kwargs: 其他可选信息（email, url, note等）

    Returns:
        账号信息字典
    """
    account = {
        "platform": platform,
        "username": username,
    }

    if "email" in kwargs:
        account["email"] = kwargs["email"]
    if "url" in kwargs:
        account["profile_url"] = kwargs["url"]
    if "note" in kwargs:
        account["note"] = kwargs["note"]

    return account


def create_account_info(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """
    创建账号信息

    Args:
        platform: 平台名称
        username: 用户名
        **kwargs: 其他可选信息

    Returns:
        账号信息字典
    """
    account = format_account(platform, username, **kwargs)
    account["validated"] = validate_account(platform, username)["valid"]
    return account


def collect_account(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """
    收集账号信息

    Args:
        platform: 平台名称
        username: 用户名
        **kwargs: 其他可选信息

    Returns:
        账号信息字典
    """
    return create_account_info(platform, username, **kwargs)
