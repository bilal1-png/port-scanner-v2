import ipaddress
import socket
import threading
from datetime import datetime


_LOG_LOCK = threading.Lock()


def check_scope(host, path="scope.txt", log=True):
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as e:
        raise ValueError(f"{host} could not be resolved") from e
    with open(path) as f:
        entries = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    allowed = False
    for e in entries:
        try:
            allowed |= ipaddress.ip_address(ip) in ipaddress.ip_network(e, strict=False)
        except ValueError:
            allowed |= host.lower() == e.lower()
    if log:
        status = "ALLOWED" if allowed else "REFUSED"
        with _LOG_LOCK, open("scan.log", "a", encoding="utf-8") as out:
            out.write(f"{datetime.now().isoformat()} {host} {ip} {status}\n")
    if not allowed:
        raise ValueError(f"{host} is not in scope.txt")
    return ip
