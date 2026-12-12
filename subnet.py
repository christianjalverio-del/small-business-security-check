"""Lab-only subnet mode for the desktop app (added at the Product Owner's request).

The spec's original rule is "one target per run". This file loosens it ONLY for
your own private lab, with extra limits so it can't turn into an internet sweeper:
  * private ranges only (10.x, 172.16-31.x, 192.168.x), never public addresses
  * at most a /24 (256 addresses) per run
  * the app only allows it with "Inside the same network" selected, asks a
    second time, and has a Stop button
The command-line scanner.py still refuses ranges.

Step 1 (discover): find which addresses have a device, using one ping plus a
quick TCP knock on a few common ports. Step 2: full scan of each live device,
one at a time, with the normal scanner (same rate limits as a single scan).
"""
import ipaddress
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# Only the three classic private ranges (RFC 1918). Python's is_private also
# includes things like link-local and documentation ranges, which we don't want here.
ALLOWED = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MAX_PREFIX = 24             # /24 = 256 addresses; /23 or bigger is refused
KNOCK_PORTS = (22, 80, 443, 445, 3389, 53)   # devices that ignore ping often answer one of these
KNOCK_TIMEOUT = 0.6         # seconds; LAN devices answer in milliseconds
WORKERS = 8                 # discovery: at most 8 addresses at once
DELAY = 0.05                # gap between starting each address


class SubnetError(ValueError):
    pass


def parse_subnet(text):
    """'10.10.10.0/24', '10.10.10.x' or '10.10.10.*' -> ip_network. Refuses anything outside the limits."""
    text = text.strip()
    m = re.fullmatch(r"(\d+\.\d+\.\d+)\.[x*]", text, re.IGNORECASE)
    if m:
        text = m.group(1) + ".0/24"
    try:
        net = ipaddress.ip_network(text, strict=False)   # strict=False lets '10.10.10.5/24' mean the whole /24
    except ValueError:
        raise SubnetError(f"'{text}' isn't a subnet. Use a form like 10.10.10.0/24 or 10.10.10.x")
    if net.version != 4:
        raise SubnetError("Only IPv4 subnets are supported.")
    if not any(net.subnet_of(a) for a in ALLOWED):
        raise SubnetError("Subnet mode only works on private lab ranges (10.x, 172.16-31.x, 192.168.x). "
                          "Public addresses must be scanned one at a time.")
    if net.prefixlen < MAX_PREFIX:
        raise SubnetError(f"/{net.prefixlen} is too big. The limit is /{MAX_PREFIX} (256 addresses) per run.")
    return net


def hosts(net):
    """Usable addresses (skips the network and broadcast addresses on /24 to /30)."""
    return [str(h) for h in net.hosts()]


def _ping(ip):
    """One ping. On Windows 'ping' can exit 0 even for 'Destination host unreachable'
    (that reply comes from the router, not the device), so we look for 'TTL=' instead."""
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", "700", ip]
        flags = subprocess.CREATE_NO_WINDOW   # don't flash a console window from the .exe
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
        flags = 0
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, creationflags=flags).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "ttl=" in out.lower()


def _knock(ip):
    """Any TCP answer, even 'closed' (a reset), proves a device is there."""
    for port in KNOCK_PORTS:
        state = _quick_probe(ip, port)
        if state in ("open", "closed"):
            return f"TCP {port} {state}"
    return None


def _quick_probe(ip, port):
    # Like checks/ports.probe but with a much shorter timeout, since this is only "is anyone home?"
    s = socket.socket()
    s.settimeout(KNOCK_TIMEOUT)
    try:
        s.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "no response"
    finally:
        s.close()


def check_host(ip):
    """Return how we know the host is up ('ping' / 'TCP 80 open' ...), or None."""
    if _ping(ip):
        return "ping"
    return _knock(ip)


def discover(addresses, stop, log):
    """Find live hosts. `stop` is a threading.Event so the Stop button can end it early."""
    live = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {}
        for ip in addresses:
            if stop.is_set():
                break
            futures[ip] = pool.submit(check_host, ip)
            time.sleep(DELAY)
        for ip, fut in futures.items():
            how = fut.result()
            if how:
                live[ip] = how
                log(f"  found {ip} ({how})")
    return live
