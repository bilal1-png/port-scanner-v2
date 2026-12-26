from scanner.core import scan_range
from rich.console import Console
import socket

console = Console()


def main():
    host = input("Target host or IP: ").strip()

    # Read and validate port range
    try:
        start = int(input("Start port: "))
        end = int(input("End port: "))
    except ValueError:
        console.print("[red]Error: Ports must be numbers.[/red]")
        return

    # Validate port values
    if not (1 <= start <= 65535 and 1 <= end <= 65535):
        console.print("[red]Error: Ports must be between 1 and 65535.[/red]")
        return

    if start > end:
        console.print("[red]Error: Start port must be less than or equal to end port.[/red]")
        return

    console.print(
        f"\n[cyan]Scanning {host} from port {start} to {end}...[/cyan]\n"
    )

    try:
        open_ports = scan_range(host, start, end)
    except socket.gaierror:
        console.print("[red]Error: Host name could not be resolved.[/red]")
        return

    if open_ports:
        for port in open_ports:
            try:
                service = socket.getservbyport(port)
            except OSError:
                service = "unknown"

            console.print(
                f"  [green]✓ Port {port} — OPEN ({service})[/green]"
            )
    else:
        console.print("[red]No open ports found.[/red]")

    console.print(
        f"\n[cyan]Scan complete. {len(open_ports)} open port(s) found.[/cyan]"
    )


if __name__ == "__main__":
    main()