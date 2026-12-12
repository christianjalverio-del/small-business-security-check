"""Parse the single target the user typed, and refuse anything that isn't one host.

Guardrail: one target per run. Ranges like 10.0.0.0/24, lists like
"a.com,b.com", and wildcards are rejected here before any packet is sent.
"""
import ipaddress
import re
import socket
from dataclasses import dataclass

# A hostname is dot-separated labels of letters, digits and hyphens.
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
                       r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


class TargetError(ValueError):
    """Raised when the input isn't exactly one host we're willing to scan."""


@dataclass
class Target:
    entered: str        # exactly what the user typed (shown in the report)
    host: str           # hostname or IP, without port
    port: int = None    # only if the user typed host:port (used for TLS/web checks)
    is_ip: bool = False
    ip: str = None      # the IP we actually connect to (filled in by resolve())
    is_private: bool = False  # 10.x, 192.168.x, etc. Hints the scan is "inside the network"


def parse(text):
    text = text.strip()
    if not text:
        raise TargetError("No target given.")
    # Strip a URL prefix people often paste, e.g. https://example.com/page
    text = re.sub(r"^[a-zA-Z]+://", "", text).split("/")[0] if "://" in text else text
    if "/" in text:
        raise TargetError("Ranges like 10.0.0.0/24 aren't allowed. Scan one host per run.")
    if any(c in text for c in ",; *"):
        raise TargetError("Only one target per run (no lists, spaces or wildcards).")

    host, port = text, None
    if text.startswith("["):                 # IPv6 with port: [2001:db8::1]:443
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            port = rest[1:]
    elif text.count(":") == 1:               # host:port (IPv6 has many colons)
        host, port = text.split(":")
    if port is not None:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise TargetError(f"'{port}' isn't a valid port number.")
        port = int(port)

    try:
        ip = ipaddress.ip_address(host)
        return Target(text, host, port, True, str(ip), ip.is_private or ip.is_loopback)
    except ValueError:
        pass
    if "-" in host and re.match(r"^[\d.\-]+$", host):
        raise TargetError("IP ranges aren't allowed. Scan one host per run.")
    if not _HOSTNAME.match(host):
        raise TargetError(f"'{host}' doesn't look like a domain name or IP address.")
    return Target(text, host.lower(), port)


def resolve(target):
    """Look up a domain's IP so the report can say exactly which IP was scanned.

    If a domain has several IPs we scan only the first one and say so, because
    scanning all of them would quietly turn one target into many.
    """
    if target.is_ip:
        return []
    infos = socket.getaddrinfo(target.host, None, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        if info[4][0] not in ips:
            ips.append(info[4][0])
    # Prefer IPv4: most small-business setups only firewall IPv4 carefully,
    # and it's what the owner will recognize.
    ips.sort(key=lambda a: ":" in a)
    target.ip = ips[0]
    addr = ipaddress.ip_address(target.ip)
    target.is_private = addr.is_private or addr.is_loopback
    return ips
