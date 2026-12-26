"""
第三方账号信息记录与存在性探测模块

``collect_account`` 仍然是原来的"记录 + 格式校验"，返回字段不变；
新增的存在性探测放在 ``probe`` 子键里，且默认关闭，
调用方需要时用 ``collect account --probe`` 显式打开。
"""

from typing import Dict, Any

from . import probe as probe_module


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
    """验证账号格式。"""
    if not platform or not username:
        return {"valid": False, "error": "platform and username are required"}

    return {"platform": platform, "username": username, "valid": True}


def format_account(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """格式化账号信息。"""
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
    """创建账号信息（保留原有 validated 字段）。"""
    account = format_account(platform, username, **kwargs)
    account["validated"] = validate_account(platform, username)["valid"]
    return account


def collect_account(
    platform: str,
    username: str,
    with_probe: bool = False,
    **kwargs,
) -> Dict[str, Any]:
    """
    收集账号信息。

    Args:
        platform: 平台名称
        username: 用户名
        with_probe: 是否做存在性探测（联网，默认关闭）

    Returns:
        原有字段（platform/username/validated）+ 可选 ``probe``
    """
    account = create_account_info(platform, username, **kwargs)
    account["probe"] = (
        probe_module.probe_account(platform, username)
        if with_probe
        else {"checked": False, "signal": "not-requested", "exists": None}
    )
    return account
