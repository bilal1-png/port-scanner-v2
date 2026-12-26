"""Exposure gap: compare the public view (OSINT) with a live scan."""
import argparse
import ipaddress
import json
import urllib.error
import urllib.request

from report import build_report, save_report
from scanner.core import scan_range
from scanner.scope import check_scope


def passive_lookup(ip):
    """Shodan InternetDB record, {} if none, None if not checked."""
    if not ipaddress.ip_address(ip).is_global:
        return None  # private and local addresses have no public record
    try:
        with urllib.request.urlopen(f"https://internetdb.shodan.io/{ip}", timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {} if e.code == 404 else None
    except (OSError, ValueError):
        return None


def compare(public, live, start, end):
    public, live = set(public), set(live)
    in_range = {p for p in public if start <= p <= end}
    return {
        "Confirmed (public and open now)": sorted(in_range & live),
        "Not in public data (open now)": sorted(live - public),
        "Public only (closed, filtered or outdated)": sorted(in_range - live),
        "Public, outside scanned range": sorted(public - in_range),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lang", choices=["en", "fr"], default="en",
                        help="language of the port advice")
    lang = parser.parse_args().lang
    try:
        target = check_scope(input("Target host or IP: ").strip())
    except ValueError as e:
        raise SystemExit(f"{e}. Refused.")
    try:
        start, end = int(input("Start port: ")), int(input("End port: "))
    except ValueError:
        raise SystemExit("Ports must be numbers.")
    if not (1 <= start <= end <= 65535 and end - start < 1024):
        raise SystemExit("Invalid port range (max 1024 ports).")

    data = passive_lookup(target)          # passive: asks Shodan, not the target
    live = scan_range(target, start, end)  # active: connects to the target

    text = build_report(target, start, end, live, lang=lang)
    text += "\n## Public view vs live scan\n"
    if data is None:
        text += "Public data not checked (non-public address or lookup failed).\n"
    else:
        for label, ports in compare(data.get("ports", []), live, start, end).items():
            text += f"- {label}: {', '.join(map(str, ports)) or 'none'}\n"
        if data.get("vulns"):
            text += "- CVEs listed publicly (unverified): " + ", ".join(data["vulns"]) + "\n"
    save_report(text)
    print(text)


if __name__ == "__main__":
    main()
