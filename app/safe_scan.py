"""Deliberately limited active TCP check for an explicitly authorized target."""

import argparse, ipaddress, os, socket


def scan(target, ports):
    if os.getenv("ASSET_MONITOR_ALLOW_ACTIVE_SCAN") != "1":
        raise PermissionError(
            "Set ASSET_MONITOR_ALLOW_ACTIVE_SCAN=1 only after authorization"
        )
    ip = ipaddress.ip_address(target)
    if not (ip.is_private or ip.is_loopback):
        raise PermissionError("Only private or loopback targets are permitted")
    result = {}
    for port in ports:
        with socket.socket() as s:
            s.settimeout(2)
            result[port] = s.connect_ex((str(ip), port)) == 0
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--target", required=True)
    p.add_argument("--ports", default="22,80,443")
    p.add_argument("--acknowledge-authorization", action="store_true")
    a = p.parse_args()
    if not a.acknowledge_authorization:
        p.error("Explicit acknowledgement is required")
    print(scan(a.target, [int(x) for x in a.ports.split(",")]))
