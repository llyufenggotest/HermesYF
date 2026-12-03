"""Host-only scope predicates, without DNS or network access.

Hosts/URLs normalize to IDNA lowercase or canonical IP literals. Invalid input
normalizes to ''. URL paths, schemes and ports do not narrow host permissions.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


def normalize_host(target: str) -> str:
    """Return a canonical host, or '' for malformed/ambiguous input."""
    if not isinstance(target, str):
        return ''
    value = target.strip()
    if not value or ('%' in value and '://' not in value) or re.search(r'[\s\\\x00-\x1f\x7f]', value):
        return ''
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        pass
    try:
        parts = urlsplit(value if '://' in value else '//' + value)
        if parts.scheme and parts.scheme.lower() not in ('http', 'https'):
            return ''
        if parts.username is not None or parts.password is not None:
            return ''
        host = parts.hostname or ''
        port = parts.port  # Invalid or out-of-range ports invalidate the input.
        if port is not None and port == 0:
            return ''
        if '://' not in value and (parts.path or parts.query or parts.fragment):
            return ''
    except ValueError:
        return ''
    if host.endswith('..'):
        return ''
    host = host.removesuffix('.').lower()
    if not host or '%' in host:
        return ''
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    if re.fullmatch(r'[0-9.]+', host):
        return ''
    try:
        host = host.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    label = r'(?!-)[a-z0-9-]{1,63}(?<!-)'
    if len(host) > 253 or not re.fullmatch(label + r'(?:\.' + label + r')*', host):
        return ''
    return host


def matches(target: str, entry: str, *, include_subdomains: bool = False) -> bool:
    """Match exact host/URL, *.domain (excluding apex), or literal IP CIDR.

    include_subdomains expands plain DNS host/URL entries, not IP entries.
    URL permissions are host-only: path/scheme/port are not restrictions.
    """
    host = normalize_host(target)
    if not host or not isinstance(entry, str):
        return False
    entry = entry.strip()
    if '://' not in entry and '/' in entry:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    wildcard = entry.startswith('*.')
    base = normalize_host(entry[2:] if wildcard else entry)
    if not base:
        return False
    try:
        ipaddress.ip_address(base)
        return not wildcard and host == base
    except ValueError:
        pass
    if wildcard:
        return host.endswith('.' + base)
    return host == base or (include_subdomains and host.endswith('.' + base))


def target_allowed(target: str, scopes: list) -> bool:
    """Exact allows do not implicitly include children; empty scope denies."""
    return isinstance(scopes, (list, tuple)) and any(matches(target, x) for x in scopes)


def target_forbidden(target: str, entries: list) -> bool:
    """Deny parents include descendants by default; *.domain excludes apex.

    Callers apply this before target_allowed so explicit denials always win.
    """
    return isinstance(entries, (list, tuple)) and any(
        matches(target, x, include_subdomains=True) for x in entries)
