import socket


def probe(ip, port, name, timeout=3):
    try:
        s = socket.create_connection((ip, port), timeout)
    except ConnectionRefusedError:
        return "closed", ""
    except OSError:
        return "filtered", ""  # no answer or unreachable
    with s:
        s.settimeout(1)
        try:
            try:
                data = s.recv(200)  # SSH, FTP and SMTP speak first
            except socket.timeout:
                # Silent service (e.g. HTTP). A very slow banner also lands here.
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {name}\r\n\r\n".encode())
                data = s.recv(200)
        except OSError:
            data = b""
    return "open", " ".join(data.decode(errors="replace").split())
