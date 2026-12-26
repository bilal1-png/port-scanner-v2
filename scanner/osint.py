import ipaddress
import json
import urllib.request


def get_json(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "portscanner-v2"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except (OSError, ValueError):
        return None  # not found or service unavailable


def lookup(host, ip):
    if not ipaddress.ip_address(ip).is_global:
        return {"ports": None, "owner": None, "subdomains": []}
    shodan = get_json(f"https://internetdb.shodan.io/{ip}")
    rdap = get_json(f"https://rdap.org/ip/{ip}")  # modern WHOIS
    certs = None
    if host != ip:
        certs = get_json(f"https://crt.sh/?q={host}&output=json")
    names = set()
    for c in certs if isinstance(certs, list) else []:
        if isinstance(c, dict):
            names.update(str(c.get("name_value", "")).split())
    return {"ports": shodan["ports"] if shodan else None,
            "owner": rdap.get("name") if rdap else None,
            "subdomains": sorted(names)[:30]}
