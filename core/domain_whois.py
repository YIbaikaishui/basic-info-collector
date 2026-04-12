"""
域名WHOIS查询模块
"""

from typing import Dict, Any

import whois

from .utils import normalize_domain, format_field, format_date


def collect_whois(domain: str) -> Dict[str, Any]:
    """
    查询域名whois信息

    Args:
        domain: 域名（如 example.com）

    Returns:
        包含whois信息的字典
    """
    domain = normalize_domain(domain)

    try:
        w = whois.whois(domain)

        return {
            "domain": format_field(w.domain_name),
            "registrar": format_field(w.registrar),
            "creation_date": format_date(w.creation_date),
            "expiration_date": format_date(w.expiration_date),
            "updated_date": format_date(w.updated_date),
            "status": format_field(w.status),
            "name_servers": format_field(w.name_servers),
            "emails": format_field(w.emails),
            "phone": format_field(w.phone),
            "org": format_field(w.org),
            "country": format_field(w.country),
            "state": format_field(w.state),
            "city": format_field(w.city),
        }
    except Exception as e:
        return {"error": str(e), "domain": domain}
