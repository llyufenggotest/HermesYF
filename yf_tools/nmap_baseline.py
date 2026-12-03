"""Bounded loopback Nmap TCP connect enumeration; no proxy claims/NSE/-sV."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import shutil
import sys
import time
import socket
import xml.etree.ElementTree as ET

from yf_tools.assessment_plan import build_plan, PlanError
from yf_tools.egress import parse_egress, connect_tcp, TargetRefused
from yf_tools.execution_io import execution_deadline, remaining, run_bounded, capture_metadata
from yf_tools.pinned_http import resolve


def scan(policy, target, *, deadline_monotonic=None):
    plan = build_plan(policy, target)
    if 'port_scan' not in [t['type'] for t in plan['tasks']]:
        raise PlanError('port_scan not approved')
    ports = policy.get('port_scan_ports')
    if not isinstance(ports, list) or not ports or len(ports) > 64 or not all(type(p) is int and 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports):
        raise PlanError('port_scan_ports requires 1..64 unique integer ports')
    base = {'kind': 'port_scan', 'engine': 'nmap_tcp_connect', 'ports': [],
            'service_detection': False, 'vulnerability_verified': False}
    deadline = execution_deadline(policy, max_seconds=150, deadline_monotonic=deadline_monotonic)
    proxy = parse_egress(policy)
    try:
        remaining(deadline)
    except TimeoutError:
        return {**base, 'engine': 'proxied_tcp_connect' if proxy else base['engine'], 'status': 'timeout'}
    if proxy is not None:
        return _proxied_scan(policy, plan['host'], ports, deadline, base)
    destinations = resolve(policy, plan['host'], ports[0])
    addresses = [ipaddress.ip_address(d[3][0]) for d in destinations]
    if not all((getattr(a, 'ipv4_mapped', None) or a).is_loopback for a in addresses):
        raise PlanError('direct Nmap restricted to loopback')
    nmap_path = shutil.which('nmap')
    if nmap_path is None:
        return {**base, 'status': 'nmap_unavailable'}
    address = str(addresses[0])
    rate = format(float(plan['requests_per_second']), '.12g')
    cmd = [nmap_path, '-sT', '-Pn', '-n', '--max-retries', '0', '--max-parallelism', '1',
           '--max-rate', rate, '-p', ','.join(str(p) for p in ports), '-oX', '-',
           *(['-6'] if addresses[0].version == 6 else []), address]
    try:
        captured = run_bounded(cmd, deadline_monotonic=deadline)
    except OSError:
        return {**base, 'status': 'nmap_error', 'diagnostic': 'spawn_failed'}
    parsed = parse_nmap_xml(captured['stdout'], expected_address=address, expected_ports=ports)
    status = parsed['status']
    if captured['timed_out']:
        status = 'timeout'
    elif captured['returncode'] != 0:
        status = 'nmap_error'
    elif captured['stdout_truncated'] or captured['stderr_truncated']:
        status = 'output_limit'
    return {**base, **parsed, 'status': status, 'capture': capture_metadata(captured),
            'pinned_address': address, 'partial': status != 'completed'}


def _proxied_scan(policy, host, ports, deadline, base):
    result = {**base, 'engine': 'proxied_tcp_connect', 'status': 'completed',
              'partial': False, 'pinned_addresses': [], 'attempted_count': 0,
              'limitations': ['TCP tunnel establishment only; not Nmap or service detection']}
    destinations = resolve(policy, host, ports[0])
    result['pinned_addresses'] = [d[3][0] for d in destinations]
    # One fixed vetted address, not a DNS fallback or a multiplied scan scope.
    family, kind, proto, sockaddr = destinations[0]
    next_connect = 0.0
    for port in ports:
        try:
            pause = next_connect - time.monotonic()
            if pause > 0:
                if pause >= remaining(deadline):
                    raise TimeoutError
                time.sleep(pause)
            remaining(deadline)
            next_connect = time.monotonic() + 1 / policy['requests_per_second']
            destination = (family, kind, proto, (sockaddr[0], port) if family == socket.AF_INET else (sockaddr[0], port, 0, 0))
            result['attempted_count'] += 1
            try:
                sock = connect_tcp(policy, destination, timeout=min(10, remaining(deadline)), deadline_monotonic=deadline)
                sock.close()
                state = 'open'
            except TargetRefused:
                state = 'closed'
            remaining(deadline)
            result['ports'].append({'port': port, 'protocol': 'tcp', 'state': state,
                                    'service': '', 'product': '', 'version': '',
                                    'vulnerability_verified': False})
        except TimeoutError:
            result.update(status='timeout', partial=True)
            break
        except OSError:
            result.update(status='transport_error', partial=True, diagnostic='proxy_tunnel_failed')
            break
    return result


def parse_nmap_xml(xml_bytes, *, expected_address=None, expected_ports=None):
    base = {'kind': 'port_scan', 'status': 'parse_error', 'ports': [], 'vulnerability_verified': False}
    if not isinstance(xml_bytes, (str, bytes)) or len(xml_bytes) > 1048576:
        return base
    if (b'<!ENTITY' in xml_bytes.upper() if isinstance(xml_bytes, bytes) else '<!ENTITY' in xml_bytes.upper()):
        return base
    try:
        root = ET.fromstring(xml_bytes)
    except (ET.ParseError, ValueError):
        # Closed port elements emitted before an interrupted XML document remain
        # useful partial evidence, but never turn an incomplete run into success.
        raw = xml_bytes if isinstance(xml_bytes, bytes) else xml_bytes.encode()
        for match in re.finditer(rb'<port\s[^>]*>.*?</port>', raw, re.S):
            try:
                item = parse_port_element(ET.fromstring(match.group()))
                if item and (expected_ports is None or item['port'] in expected_ports):
                    base['ports'].append(item)
            except ET.ParseError:
                pass
        return base
    if root.tag != 'nmaprun':
        return base
    hosts = root.findall('host')
    invalid = not hosts
    ports = []
    seen = set()
    for host in hosts:
        if host.get('timedout', 'false') != 'false':
            invalid = True
        if expected_address is not None:
            values = [a.get('addr') for a in host.findall('address') if a.get('addrtype') in ('ipv4', 'ipv6')]
            if values != [expected_address]:
                invalid = True
                continue
        for element in host.findall('ports/port'):
            item = parse_port_element(element)
            if item is None or item['port'] in seen or (expected_ports is not None and item['port'] not in expected_ports):
                invalid = True
                continue
            seen.add(item['port'])
            ports.append(item)
        # Nmap aggregates uninteresting closed/filtered ports into extraports.
        for element in host.findall('ports/extraports'):
            try:
                if element.get('state') not in ('closed', 'filtered') or int(element.get('count', '0')) <= 0:
                    invalid = True
            except ValueError:
                invalid = True
    finished = root.find('runstats/finished')
    if finished is None or finished.get('exit') != 'success':
        invalid = True
    if expected_ports is not None:
        extra = sum(int(x.get('count', '0')) for x in root.findall('host/ports/extraports') if (x.get('count') or '').isdigit())
        if len(ports) + extra != len(expected_ports):
            invalid = True
    elif not ports:
        invalid = True
    return {**base, 'ports': ports, 'status': 'parse_error' if invalid else 'completed'}


def parse_port_element(port_elem):
    try:
        value = port_elem.get('portid', '')
        if not value.isdigit():
            return None
        port = int(value)
        state_element = port_elem.find('state')
        state = state_element.get('state') if state_element is not None else None
        if not 1 <= port <= 65535 or port_elem.get('protocol') != 'tcp' or state not in ('open', 'closed', 'filtered', 'unfiltered', 'open|filtered', 'closed|filtered'):
            return None
        service = port_elem.find('service')
        # Free-form banners/product/version may contain target-controlled secrets.
        name = service.get('name', '') if service is not None else ''
        if not re.fullmatch(r'[A-Za-z0-9._/-]{0,64}', name):
            name = ''
        return {'port': port, 'protocol': 'tcp', 'state': state, 'service': name,
                'product': '', 'version': '', 'vulnerability_verified': False}
    except (ValueError, AttributeError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', required=True)
    parser.add_argument('--target', required=True)
    args = parser.parse_args()
    try:
        result = scan(json.loads(Path(args.policy).read_text()), args.target)
    except (ValueError, OSError):
        print('nmap_baseline: invalid policy or target', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['status'] == 'completed' else 2


if __name__ == '__main__':
    sys.exit(main())
