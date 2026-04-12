#!/usr/bin/env python3
"""
基础信息收集CLI工具
命令行入口，解析参数并调用各模块
"""

import argparse
import json
import sys
import os

# 添加当前目录到路径，以便导入core
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import (
    collect_website,
    collect_whois,
    collect_phone,
    collect_account,
)


def cmd_collect(args):
    """执行收集命令"""
    if args.type == "website":
        result = collect_website(args.target)
        output = {
            "status": "success",
            "command": "collect website",
            "data": {"url": args.target, "info": result},
        }
    elif args.type == "whois":
        result = collect_whois(args.target)
        output = {
            "status": "success",
            "command": "collect whois",
            "data": {"domain": args.target, "whois": result},
        }
    elif args.type == "phone":
        result = collect_phone(args.target)
        output = {"status": "success", "command": "collect phone", "data": result}
    elif args.type == "account":
        # account 需要 platform 和 username
        result = collect_account(args.platform, args.username)
        output = {"status": "success", "command": "collect account", "data": result}
    else:
        output = {"status": "error", "message": f"Unknown collect type: {args.type}"}

    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="基础信息收集工具 - 收集网站信息、域名whois信息、手机号、账号信息",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="可用命令")

    # collect 命令
    collect_parser = subparsers.add_parser("collect", help="收集信息")
    collect_subparsers = collect_parser.add_subparsers(dest="type", help="收集类型")

    # website 子命令
    website_parser = collect_subparsers.add_parser("website", help="收集网站信息")
    website_parser.add_argument("target", help="目标URL")
    website_parser.set_defaults(func=cmd_collect)

    # whois 子命令
    whois_parser = collect_subparsers.add_parser("whois", help="查询域名whois信息")
    whois_parser.add_argument("target", help="目标域名")
    whois_parser.set_defaults(func=cmd_collect)

    # phone 子命令
    phone_parser = collect_subparsers.add_parser("phone", help="从网站提取手机号")
    phone_parser.add_argument("target", help="目标URL")
    phone_parser.set_defaults(func=cmd_collect)

    # account 子命令
    account_parser = collect_subparsers.add_parser("account", help="记录账号信息")
    account_parser.add_argument("platform", help="平台名称")
    account_parser.add_argument("username", help="用户名")
    account_parser.set_defaults(func=cmd_collect)

    args = parser.parse_args()

    if hasattr(args, "func"):
        return args.func(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
