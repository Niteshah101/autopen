"""Scope allowlist — the backend refuses any target outside it.

This is the core safety control: it is enforced on the server, not just in the
UI, so an out-of-scope target can never be scanned even if the front-end is
bypassed.
"""
import ipaddress
from urllib.parse import urlparse

from .config import ALLOWED_SCOPE


def _host_of(target: str) -> str:
    """Extract a bare host/IP from a URL or plain target string."""
    target = target.strip()
    if "://" in target:
        return (urlparse(target).hostname or "").strip()
    # strip any path or port on a bare host:port/...
    host = target.split("/")[0]
    # keep IPv6 brackets out; split port only for host:port where host has no ':'
    if host.count(":") == 1:
        host = host.split(":")[0]
    return host


def _matches(host: str, rule: str) -> bool:
    rule = rule.strip()
    if not rule:
        return False

    # wildcard suffix, e.g. *.web-security-academy.net
    if rule.startswith("*."):
        suffix = rule[1:]  # ".web-security-academy.net"
        return host == rule[2:] or host.endswith(suffix)

    # CIDR / IP range
    if "/" in rule:
        try:
            net = ipaddress.ip_network(rule, strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False

    # exact match (IP or hostname), case-insensitive for hostnames
    return host.lower() == rule.lower()


def is_in_scope(target: str) -> bool:
    host = _host_of(target)
    if not host:
        return False
    return any(_matches(host, rule) for rule in ALLOWED_SCOPE)


def scope_summary() -> str:
    return ", ".join(ALLOWED_SCOPE) if ALLOWED_SCOPE else "(empty — nothing allowed)"
