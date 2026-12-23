
#!/usr/bin/env python3
"""
NetGuard Lite - Beginner Network Security Scanner

Scans selected TCP ports on a host you own or are
explicitly authorized to assess.
"""

import argparse
import json
import socket
import time
from datetime import datetime, timezone


COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135,
    139, 143, 443, 445, 3306, 3389, 5432,
    5900, 8080, 8443
]

SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP Proxy/Alt HTTP",
    8443: "HTTPS Alt"
}

RISKY_PORTS = {
    21: "FTP may transmit credentials without encryption.",
    23: "Telnet is unencrypted and should generally be avoided.",
    445: "SMB should not be exposed to untrusted networks.",
    3389: "RDP should be restricted to trusted networks.",
    5900: "VNC access should be protected and restricted."
}


def parse_ports(port_argument):
    """Parse comma-separated ports and ranges."""
    ports = set()

    for item in port_argument.split(","):
        item = item.strip()

        if "-" in item:
            parts = item.split("-")

            if len(parts) != 2:
                raise ValueError("Invalid port range.")

            start, end = map(int, parts)

            if start > end:
                raise ValueError("Range start must not exceed end.")

            if end - start > 1023:
                raise ValueError("Maximum range size is 1024 ports.")

            ports.update(range(start, end + 1))
        else:
            ports.add(int(item))

    if not ports:
        raise ValueError("At least one port is required.")

    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Ports must be between 1 and 65535.")

    if len(ports) > 1024:
        raise ValueError("Maximum 1024 ports per scan.")

    return sorted(ports)


def validate_target(target):
    """Resolve the target hostname or IP address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError("Unable to resolve target hostname.")


def scan_port(target_ip, port, timeout):
    """Check whether a TCP port accepts a connection."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))

            if result == 0:
                return True

    except OSError:
        pass

    return False


def get_service(port):
    """Return a known service name."""
    return SERVICES.get(port, "Unknown")


def get_risk(port):
    """Return a basic security recommendation."""
    return RISKY_PORTS.get(
        port,
        "Review whether this service needs to be accessible."
    )


def scan_host(target, ports, timeout):
    """Scan the selected TCP ports."""
    target_ip = validate_target(target)

    print("\n======================================")
    print("          NETGUARD LITE")
    print("       NETWORK SECURITY SCANNER")
    print("======================================")

    print(f"Target: {target}")
    print(f"Resolved IP: {target_ip}")
    print(f"Ports to scan: {len(ports)}")
    print("\nStarting TCP scan...\n")

    results = []
    start_time = time.time()

    for port in ports:
        is_open = scan_port(target_ip, port, timeout)

        if is_open:
            service = get_service(port)

            result = {
                "port": port,
                "protocol": "TCP",
                "state": "OPEN",
                "service": service,
                "risk": (
                    "REVIEW"
                    if port in RISKY_PORTS
                    else "NORMAL REVIEW"
                ),
                "recommendation": get_risk(port)
            }

            results.append(result)

            print(
                f"[OPEN] TCP/{port:<5} "
                f"Service: {service:<18} "
                f"Risk: {result['risk']}"
            )

    duration = round(time.time() - start_time, 2)

    print("\n======================================")
    print("             SCAN SUMMARY")
    print("======================================")
    print(f"Target IP: {target_ip}")
    print(f"Ports checked: {len(ports)}")
    print(f"Open ports: {len(results)}")
    print(f"Duration: {duration} seconds")

    if not results:
        print("No open TCP ports found.")

    print("======================================")

    return {
        "tool": "NetGuard Lite",
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "target_ip": target_ip,
        "ports_scanned": len(ports),
        "open_ports": len(results),
        "duration_seconds": duration,
        "results": results
    }


def main():
    parser = argparse.ArgumentParser(
        description="NetGuard Lite - Basic TCP port scanner"
    )

    parser.add_argument(
        "target",
        help="Authorized target IP address or hostname"
    )

    parser.add_argument(
        "--ports",
        default=",".join(map(str, COMMON_PORTS)),
        help="Ports, e.g. 22,80,443 or 1-100"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Connection timeout in seconds (default: 0.5)"
    )

    parser.add_argument(
        "--output",
        default="netguard_report.json",
        help="JSON report filename"
    )

    args = parser.parse_args()

    if not 0.1 <= args.timeout <= 2.0:
        parser.error("Timeout must be between 0.1 and 2.0 seconds.")

    try:
        ports = parse_ports(args.ports)

        report = scan_host(
            args.target,
            ports,
            args.timeout
        )

        with open(args.output, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"\nReport saved: {args.output}")

    except ValueError as error:
        parser.error(str(error))

    except OSError as error:
        print(f"System error: {error}")


if __name__ == "__main__":
    main()
