"""Fail-closed numeric TCP routing: HTTP CONNECT, SOCKS5, explicit loopback lab.

No ambient proxy variables, proxy DNS, credentials, retries, or direct fallback.
"""
import ipaddress
import socket
import struct
import time

from yf_tools.execution_io import remaining
from urllib.parse import urlsplit

from yf_tools.assessment_plan import PlanError


class TargetRefused(OSError):
    """Only an explicit SOCKS5 connection-refused result, never proxy failure."""


def parse_egress(policy):
    """Return {scheme, host, port}, or None for an explicit loopback-only lab.

    egress is authoritative. egress_socks5 is an optional separately declared
    SOCKS endpoint, not an automatic fallback or a guessed adjacent port.
    """
    value = policy.get('egress')
    if value is None:
        if policy.get('allow_direct_loopback') is True:
            return None
        raise PlanError('explicit egress or allow_direct_loopback=true required')
    if not isinstance(value, str) or value != value.strip() or not value:
        raise PlanError('invalid egress')
    try:
        url = urlsplit(value)
        address = ipaddress.ip_address(url.hostname or '')
        if (url.scheme not in ('http', 'socks5') or url.username is not None or
                url.password is not None or url.path or url.query or url.fragment or
                (url.port is None or not 1 <= url.port <= 65535) or '%' in (url.hostname or '') or
                address.is_unspecified or address.is_multicast):
            raise ValueError
        return {'scheme': url.scheme, 'host': str(address), 'port': url.port}
    except ValueError as exc:
        raise PlanError('egress requires http/socks5 numeric host and explicit port') from exc


def _receive(sock, count, deadline):
    value = bytearray()
    while len(value) < count:
        sock.settimeout(remaining(deadline))
        chunk = sock.recv(count - len(value))
        if not chunk:
            raise OSError('proxy closed tunnel handshake')
        value.extend(chunk)
    return bytes(value)


def check_destination(policy, host):
    """Explicit host/IP exclusions also govern numeric DNS destinations."""
    from yf_tools.scope import target_forbidden
    denied = list(policy.get('exclude') or []) + list(policy.get('_contract_forbidden') or [])
    if target_forbidden(host, denied):
        from yf_tools.assessment_plan import ScopeViolation
        raise ScopeViolation('destination explicitly forbidden')


def connect_tcp(policy, destination, *, timeout=10, deadline_monotonic=None):
    """Connect a vetted (family,type,proto,numeric_sockaddr), never re-resolve."""
    deadline = min(time.monotonic() + timeout, deadline_monotonic if deadline_monotonic is not None else float("inf"))
    remaining(deadline)
    proxy = parse_egress(policy)
    family, socktype, proto, sockaddr = destination
    address = ipaddress.ip_address(sockaddr[0])
    check_destination(policy, str(address))
    effective = getattr(address, 'ipv4_mapped', None) or address
    check_destination(policy, str(effective))
    if address.is_unspecified or address.is_multicast:
        raise PlanError('unsupported destination')
    if proxy is None:
        if not effective.is_loopback:
            raise PlanError('direct routing restricted to loopback')
        endpoint = sockaddr
    else:
        proxy_address = ipaddress.ip_address(proxy['host'])
        family = socket.AF_INET if proxy_address.version == 4 else socket.AF_INET6
        endpoint = (proxy['host'], proxy['port'])
    sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        sock.settimeout(remaining(deadline))
        sock.connect(endpoint)
        if proxy is None:
            return sock
        if proxy['scheme'] == 'http':
            authority = f'[{address}]:{sockaddr[1]}' if address.version == 6 else f'{address}:{sockaddr[1]}'
            sock.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode('ascii'))
            # One-byte reads avoid consuming tunneled data after the header.
            header = bytearray()
            while not header.endswith(b'\r\n\r\n'):
                if len(header) >= 16384:
                    raise OSError('proxy response header too large')
                header.extend(_receive(sock, 1, deadline))
            first = bytes(header).split(b'\r\n', 1)[0].split()
            if len(first) < 2 or first[0] not in (b'HTTP/1.0', b'HTTP/1.1') or first[1] != b'200':
                raise OSError('proxy CONNECT rejected')
        else:
            sock.sendall(b'\x05\x01\x00')
            if _receive(sock, 2, deadline) != b'\x05\x00':
                raise OSError('SOCKS5 no-auth negotiation rejected')
            atyp = b'\x01' if address.version == 4 else b'\x04'
            sock.sendall(b'\x05\x01\x00' + atyp + address.packed + struct.pack('!H', sockaddr[1]))
            reply = _receive(sock, 4, deadline)
            if reply == b'\x05\x05\x00\x01':
                raise TargetRefused('SOCKS5 target connection refused')
            if reply[:3] != b'\x05\x00\x00' or reply[3] not in (1, 4):
                raise OSError('SOCKS5 numeric tunnel rejected')
            _receive(sock, (4 if reply[3] == 1 else 16) + 2, deadline)
        return sock
    except BaseException:
        sock.close()
        raise
