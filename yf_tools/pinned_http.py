"""DNS-vetted HEAD transport: numeric sockets, original Host and verified TLS SNI.

Numeric HTTP CONNECT/SOCKS5 routing preserves Host/SNI and TLS verification.
Explicit loopback labs only for direct sockets; no redirects/retries.
"""
from contextlib import contextmanager
import http.client
import ipaddress
import socket
import ssl
import threading
import time

from yf_tools.assessment_plan import PlanError, ScopeViolation
from yf_tools.egress import connect_tcp, parse_egress, check_destination
from yf_tools.execution_io import execution_deadline, remaining


def approved_addresses(policy, host):
    """Validate an exact-host map entry without performing DNS or connecting."""
    mapping = policy.get('dns_addresses')
    if not isinstance(mapping, dict):
        raise PlanError('explicit dns_addresses map required for domains')
    values = mapping.get(host)
    if not isinstance(values, list) or not values:
        raise PlanError('nonempty dns_addresses list required for exact hostname')
    approved = set()
    for value in values:
        if not isinstance(value, str) or '%' in value:
            raise PlanError('dns_addresses must contain unscoped literal IPs')
        try:
            approved.add(ipaddress.ip_address(value))
        except ValueError as exc:
            raise PlanError('dns_addresses must contain literal IPs, not CIDRs') from exc
    return approved


def resolve(policy, host, port):
    """Veto the whole A/AAAA answer set before permitting any socket connection."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        check_destination(policy, str(literal))
        check_destination(policy, str(getattr(literal, 'ipv4_mapped', None) or literal))
        if literal.is_unspecified or literal.is_multicast or "%" in host:
            raise PlanError("unsupported IP address")
        family = socket.AF_INET if literal.version == 4 else socket.AF_INET6
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                 (str(literal), port) if family == socket.AF_INET else (str(literal), port, 0, 0))]
    approved = approved_addresses(policy, host)
    try:
        if policy.get('egress') is not None:
            # No local DNS packets in proxy mode; the explicit pin is the entire
            # approved answer set and only numeric destinations enter tunnels.
            records = [(socket.AF_INET if a.version == 4 else socket.AF_INET6,
                        socket.SOCK_STREAM, socket.IPPROTO_TCP, '',
                        (str(a), port)) for a in sorted(approved, key=lambda a: (a.version, int(a)))]
        else:
            records = socket.getaddrinfo(host, port, socket.AF_UNSPEC,
                                         socket.SOCK_STREAM, socket.IPPROTO_TCP)
    except OSError as exc:
        raise PlanError('DNS resolution failed') from exc
    if not records:
        raise PlanError('DNS resolution returned no addresses')
    vetted = []
    for family, socktype, proto, _canonname, sockaddr in records:
        if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
            raise PlanError('unsupported DNS answer')
        try:
            address = ipaddress.ip_address(sockaddr[0])
        except ValueError as exc:
            raise PlanError('invalid DNS answer') from exc
        if '%' in sockaddr[0] or address not in approved:
            raise ScopeViolation('DNS answer outside approved addresses')
        if address.is_unspecified or address.is_multicast:
            raise PlanError('unsupported DNS address')
        # IPv4-mapped IPv6 must not provide an escape from the private-IP gate.
        effective = getattr(address, 'ipv4_mapped', None) or address
        check_destination(policy, str(address))
        check_destination(policy, str(effective))
        if (effective.is_loopback or effective.is_private or effective.is_link_local) and policy.get('allow_private_dns') is not True:
            raise ScopeViolation('private DNS addresses require allow_private_dns=true')
        if (family == socket.AF_INET) != (address.version == 4):
            raise PlanError('DNS address family mismatch')
        # Reconstruct from the numeric IP and approved port, not resolver metadata.
        numeric = (str(address), port) if family == socket.AF_INET else (str(address), port, 0, 0)
        record = (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, numeric)
        if record not in vetted:
            vetted.append(record)
    return vetted


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, destination, *, timeout=10, policy=None):
        super().__init__(host, port, timeout=timeout)
        self.destination = destination
        self.policy = policy

    def connect(self):
        self.sock = connect_tcp(self.policy or {}, self.destination, timeout=self.timeout)


class PinnedHTTPSConnection(PinnedHTTPConnection):
    def __init__(self, host, port, destination, *, timeout=10, context=None, policy=None):
        super().__init__(host, port, destination, timeout=timeout, policy=policy)
        self.context = context if context is not None else ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED:
            raise PlanError('TLS certificate and hostname verification required')

    def connect(self):
        super().connect()
        try:
            self.sock = self.context.wrap_socket(self.sock, server_hostname=self.host)
        except BaseException:
            self.close()
            raise


@contextmanager
def head(policy, host, port, scheme, path, *, ssl_context=None, deadline_monotonic=None):
    """One HEAD using the first vetted address; all answers must be approved."""
    if scheme not in ('http', 'https'):
        raise PlanError('HTTP(S) required')
    deadline = execution_deadline(policy, max_seconds=10, deadline_monotonic=deadline_monotonic)
    remaining(deadline)
    parse_egress(policy)
    destinations = resolve(policy, host, port)
    if scheme == 'https':
        connection = PinnedHTTPSConnection(host, port, destinations[0], context=ssl_context, policy=policy, timeout=remaining(deadline))
    else:
        connection = PinnedHTTPConnection(host, port, destinations[0], policy=policy, timeout=remaining(deadline))
    # http.client buffers header reads; per-read socket timeout alone permits a
    # slow peer to extend the total deadline indefinitely. Shut down the live
    # socket at the absolute deadline as well as bounding each operation.
    active_socket = None
    def expire():
        sock = active_socket if active_socket is not None else connection.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    timer = threading.Timer(remaining(deadline), expire)
    timer.daemon = True
    timer.start()
    try:
        connection.connect()
        active_socket = connection.sock
        remaining(deadline)
        connection.request('HEAD', path or '/', headers={'User-Agent': 'HermesYF-HTTPBaseline/0.1'})
        with connection.getresponse() as response:
            remaining(deadline)
            yield response
    except (OSError, http.client.HTTPException):
        if time.monotonic() >= deadline:
            raise TimeoutError('execution deadline expired') from None
        raise
    finally:
        timer.cancel()
        connection.close()
