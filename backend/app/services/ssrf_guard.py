import ipaddress
import socket
from urllib.parse import urlparse


BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def validate_url_safety(url: str) -> tuple[bool, str]:
    """
    Validates a URL against SSRF, private IPs, localhost, and unsafe schemes.
    Returns (is_safe_for_lookup, reason).
    """
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, "Malformed URL"

    if parsed.scheme not in {"http", "https"}:
        return False, f"Unsafe or unsupported scheme: {parsed.scheme or 'none'}"

    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        return False, "Missing hostname"

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        return False, f"Blocked internal/reserved hostname: {hostname}"

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if is_private_or_reserved_ip(hostname):
            return False, f"Blocked private/reserved IP address: {hostname}"
    except ValueError:
        pass

    # DNS resolution check against private/reserved IPs (DNS rebinding mitigation)
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            resolved_ip = info[4][0]
            if is_private_or_reserved_ip(resolved_ip):
                return False, f"Hostname resolves to blocked private/reserved IP: {resolved_ip}"
    except socket.gaierror:
        # Unresolvable domain is not an SSRF bypass, but cannot be resolved
        return True, "Domain could not be resolved via DNS"
    except Exception:
        return True, "DNS check skipped"

    return True, "URL passed SSRF safety checks"
