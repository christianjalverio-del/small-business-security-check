"""Sprint A slice: check one domain's TLS certificate, answer in plain English."""
import socket
import ssl
import sys
from datetime import datetime, timezone
 
 
def check(target):
    domain, _, port = target.partition(":")
    port = int(port) if port else 443
    ctx = ssl.create_default_context()  # verifies expiry, hostname, and trust for us
    try:
        with socket.create_connection((domain, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        reason = e.verify_message or str(e)
        if "expired" in reason:
            return f"PROBLEM: {domain}'s certificate has expired. Visitors see a scary warning. Renew it now."
        if "match" in reason or "hostname" in reason:
            return f"PROBLEM: {domain}'s certificate is for a different site name. Browsers will warn visitors."
        return f"PROBLEM: {domain}'s certificate can't be trusted ({reason})."
    except (socket.gaierror, socket.timeout, ConnectionError, OSError) as e:
        return f"COULD NOT CHECK: couldn't connect to {domain} on port {port} ({e})."
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    if days < 30:
        return f"WARNING: {domain}'s certificate expires in {days} days. Renew it soon."
    return f"OK: {domain}'s certificate is valid and expires in {days} days."
 
 
if __name__ == "__main__":
    for d in sys.argv[1:]:
        print(check(d))