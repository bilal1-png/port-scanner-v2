import socket
from concurrent.futures import ThreadPoolExecutor

def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except socket.error:
        return False
def scan_range(host: str, start: int, end: int, timeout: float = 1.0) -> list:
    ip = socket.gethostbyname(host)  # a DNS failure raises instead of looking "closed"
    ports = range(start, end + 1)
    with ThreadPoolExecutor(max_workers=100) as pool:
        results = pool.map(lambda port: scan_port(ip, port, timeout), ports)
        return [port for port, is_open in zip(ports, results) if is_open]
