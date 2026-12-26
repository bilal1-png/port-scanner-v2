"""Turn a list of open ports into a plain-language exposure report."""
from datetime import datetime
from pathlib import Path

ADVICE = {
    21: {"en": "FTP sends passwords in clear text. Use SFTP.",
         "fr": "FTP envoie les mots de passe en clair. Utilisez SFTP."},
    22: {"en": "SSH: use keys and limit who can connect.",
         "fr": "SSH : utilisez des clés et limitez les accès."},
    23: {"en": "Telnet is unencrypted. Disable it and use SSH.",
         "fr": "Telnet n'est pas chiffré. Désactivez-le et utilisez SSH."},
    80: {"en": "HTTP is unencrypted. Redirect to HTTPS.",
         "fr": "HTTP n'est pas chiffré. Redirigez vers HTTPS."},
    445: {"en": "SMB should not be exposed to the Internet. Filter it.",
          "fr": "SMB ne doit pas être exposé à Internet. Filtrez-le."},
    3389: {"en": "Put RDP behind a VPN.",
           "fr": "Placez RDP derrière un VPN."},
}

TEXT = {
    "en": {"title": "Exposure report", "ok": "Expected", "bad": "UNEXPECTED",
           "none": "No open ports found in the scanned range.",
           "default": "Check that this service is needed."},
    "fr": {"title": "Rapport d'exposition", "ok": "Attendu", "bad": "INATTENDU",
           "none": "Aucun port ouvert dans la plage analysée.",
           "default": "Vérifiez que ce service est nécessaire."},
}


def build_report(target, start, end, open_ports, expected=(), lang="en"):
    t = TEXT[lang]
    lines = [f"# {t['title']}: {target}",
             f"{datetime.now():%Y-%m-%d %H:%M} | TCP {start}-{end}", ""]
    # Unexpected ports come first
    for port in sorted(open_ports, key=lambda p: (p in expected, p)):
        status = t["ok"] if port in expected else t["bad"]
        advice = ADVICE.get(port, {}).get(lang, t["default"])
        lines.append(f"- **{port}** [{status}] {advice}")
    if not open_ports:
        lines.append(t["none"])
    return "\n".join(lines) + "\n"


def save_report(text, path="report.md"):
    Path(path).write_text(text, encoding="utf-8")
