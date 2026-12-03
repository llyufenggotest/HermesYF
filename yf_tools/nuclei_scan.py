"""Reviewed, hash-pinned HTTP-only Nuclei templates behind a numeric egress relay.

Accepted templates are a conservative JSON subset (also valid YAML), not arbitrary
Nuclei programs. The relay enforces reviewed method/path, TLS, budget and deadline.
This is not a sandbox for a malicious scanner binary.
"""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import threading
import time
from urllib.parse import urlsplit, urlunsplit

from yf_tools.assessment_plan import build_plan, PlanError
from yf_tools.egress import parse_egress
from yf_tools.execution_io import execution_deadline, remaining, run_bounded, capture_metadata, sanitize_url
from yf_tools.pinned_http import resolve, PinnedHTTPConnection, PinnedHTTPSConnection


class ScanError(PlanError):
    pass


def _path(value):
    return (isinstance(value, str) and bool(re.fullmatch(r'/[A-Za-z0-9_./~-]*', value))
            and not value.startswith('//') and '..' not in value.split('/'))


def _review_templates(policy, target):
    names = policy.get('nuclei_templates')
    maximum = policy.get('max_templates', 100)
    if type(maximum) is not int or not 1 <= maximum <= 100:
        raise ScanError('max_templates must be 1..100')
    if not isinstance(names, list) or not names or len(names) > maximum or not all(isinstance(n, str) for n in names) or len(set(names)) != len(names):
        raise ScanError('explicit unique nuclei_templates list required')
    hashes = policy.get('nuclei_template_hashes')
    if not isinstance(hashes, dict):
        raise ScanError('nuclei_template_hashes required')
    directory = policy.get('approved_template_dir')
    if not isinstance(directory, str) or not directory:
        raise ScanError('approved_template_dir required')
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ScanError('approved_template_dir must be directory')
    allowed_paths = policy.get('http_paths')
    if not isinstance(allowed_paths, list) or not allowed_paths or not all(_path(p) for p in allowed_paths):
        raise ScanError('explicit literal http_paths required')
    target_url = urlsplit(target)
    if target_url.scheme not in ('http', 'https') or target_url.query or target_url.fragment or target_url.username is not None or (target_url.path or '/') not in allowed_paths:
        raise ScanError('explicit approved HTTP(S) URL required')
    port = target_url.port or (443 if target_url.scheme == 'https' else 80)
    ports = policy.get('http_ports')
    if not isinstance(ports, list) or not ports or not all(type(p) is int and 1 <= p <= 65535 for p in ports) or port not in ports:
        raise ScanError('explicit approved http_ports required')
    reviewed = []
    ids = set()
    for name in names:
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts or not relative.parts:
            raise ScanError('template path must be relative without traversal')
        candidate = root
        for part in relative.parts:
            candidate = candidate / part
            if candidate.is_symlink():
                raise ScanError('template symlinks not supported')
        try:
            candidate.resolve(strict=True).relative_to(root)
            fd = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 65536:
                    raise ScanError('template must be a bounded regular file')
                raw = handle.read(65537)
        except (OSError, ValueError) as exc:
            raise ScanError('template not a readable contained regular file') from exc
        digest = hashlib.sha256(raw).hexdigest()
        if hashes.get(name) != digest:
            raise ScanError('template hash mismatch')
        try:
            template = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise ScanError('only reviewed JSON HTTP template subset supported') from exc
        if not isinstance(template, dict) or set(template) != {'id', 'info', 'http'}:
            raise ScanError('unsupported template protocol/fields')
        identifier = template['id']
        if not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', identifier) or identifier in ids:
            raise ScanError('unique template ID required')
        ids.add(identifier)
        info = template['info']
        if not isinstance(info, dict) or set(info) != {'name', 'author', 'severity'} or not all(isinstance(v, str) and 0 < len(v) <= 256 for v in info.values()) or info['severity'] not in ('info', 'low', 'medium', 'high', 'critical', 'unknown'):
            raise ScanError('invalid template metadata')
        blocks = template['http']
        if not isinstance(blocks, list) or not 1 <= len(blocks) <= 16:
            raise ScanError('bounded HTTP request list required')
        requests = []
        safe_blocks = []
        for block in blocks:
            if not isinstance(block, dict) or set(block) != {'method', 'path', 'matchers'} or block['method'] not in ('GET', 'HEAD'):
                raise ScanError('only GET/HEAD literal-path requests supported')
            paths = block['path']
            if not isinstance(paths, list) or not 1 <= len(paths) <= 16:
                raise ScanError('bounded literal paths required')
            derived = []
            for path in paths:
                if not isinstance(path, str) or not path.startswith('{{BaseURL}}'):
                    raise ScanError('path requires BaseURL plus literal approved path')
                suffix = path[len('{{BaseURL}}'):]
                if not _path(suffix) or suffix not in allowed_paths:
                    raise ScanError('derived HTTP path not approved')
                derived.append('{{BaseURL}}' + suffix)
                requests.append((block['method'], suffix))
            matchers = block['matchers']
            if not isinstance(matchers, list) or not 1 <= len(matchers) <= 16:
                raise ScanError('bounded simple matchers required')
            for matcher in matchers:
                if not isinstance(matcher, dict):
                    raise ScanError('invalid matcher')
                if matcher.get('type') == 'word':
                    if set(matcher) != {'type', 'part', 'words'} or matcher['part'] not in ('body', 'header') or not isinstance(matcher['words'], list) or not 1 <= len(matcher['words']) <= 16 or not all(isinstance(w, str) and 0 < len(w) <= 1024 and '{{' not in w for w in matcher['words']):
                        raise ScanError('invalid word matcher')
                elif matcher.get('type') == 'status':
                    if set(matcher) != {'type', 'status'} or not isinstance(matcher['status'], list) or not 1 <= len(matcher['status']) <= 16 or not all(type(s) is int and 100 <= s <= 599 for s in matcher['status']):
                        raise ScanError('invalid status matcher')
                else:
                    raise ScanError('unsupported matcher type')
            safe_blocks.append({'method': block['method'], 'path': derived, 'matchers': matchers})
        safe = {'id': identifier, 'info': info, 'http': safe_blocks}
        reviewed.append({'name': name, 'sha256': digest, 'id': identifier,
                         'template': safe, 'requests': requests})
    return reviewed


def validate_policy(policy, target):
    plan = build_plan(policy, target)
    if 'template_scan' not in [t['type'] for t in plan['tasks']]:
        raise ScanError('template_scan not approved')
    _review_templates(policy, target)
    return plan


class _Relay(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


class _RelayHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self._forward()

    def do_HEAD(self):
        self._forward()

    def _forward(self):
        relay = self.server
        connection = None
        timer = None
        try:
            if (self.command, self.path) not in relay.allowed or self.headers.get('Content-Length') not in (None, '0') or self.headers.get('Transfer-Encoding'):
                relay.errors.append('request_rejected')
                self.send_error(403)
                return
            with relay.lock:
                if relay.count >= relay.budget:
                    raise PlanError('request budget exhausted')
                pause = relay.next_request - time.monotonic()
                if pause > 0:
                    if pause >= remaining(relay.deadline):
                        raise TimeoutError
                    time.sleep(pause)
                remaining(relay.deadline)
                relay.count += 1
                relay.next_request = time.monotonic() + 1 / relay.rate
                cls = PinnedHTTPSConnection if relay.scheme == 'https' else PinnedHTTPConnection
                connection = cls(relay.host, relay.port, relay.destination,
                                 policy=relay.policy, timeout=min(10, remaining(relay.deadline)))
                connection.connect()
                active_socket = connection.sock
                def expire():
                    if active_socket is not None:
                        try:
                            import socket
                            active_socket.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                timer = threading.Timer(remaining(relay.deadline), expire)
                timer.daemon = True
                timer.start()
                connection.request(self.command, self.path, headers={'User-Agent': 'HermesYF-ReviewedTemplate/1'})
                response = connection.getresponse()
                body = b'' if self.command == 'HEAD' else response.read(1048577)
                if len(body) > 1048576:
                    raise PlanError('response body limit')
                remaining(relay.deadline)
                self.send_response(response.status)
                # Matchers can inspect bounded headers, but response cookies are
                # never included in reports and redirects remain disabled.
                for key, value in response.getheaders():
                    if key.lower() not in ('connection', 'transfer-encoding', 'content-length', 'content-encoding'):
                        self.send_header(key, value)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
        except (OSError, http.client.HTTPException, PlanError):
            relay.errors.append('upstream_failed')
            try:
                self.send_error(502)
            except OSError:
                pass
        finally:
            if timer is not None:
                timer.cancel()
            if connection is not None:
                connection.close()


def execute_scan(policy, target, *, deadline_monotonic=None):
    plan = validate_policy(policy, target)
    reviewed = _review_templates(policy, target)
    deadline = execution_deadline(policy, max_seconds=300, deadline_monotonic=deadline_monotonic)
    parse_egress(policy)
    url = urlsplit(target)
    port = url.port or (443 if url.scheme == 'https' else 80)
    base = {'kind': 'nuclei_template_scan', 'target': sanitize_url(target), 'matches': [],
            'match_count': 0, 'parse_error_count': 0, 'vulnerability_verified': False,
            'template_count': len(reviewed), 'template_manifest': [
                {k: r[k] for k in ('name', 'sha256', 'id')} for r in reviewed]}
    try:
        remaining(deadline)
    except TimeoutError:
        return {**base, 'status': 'timeout'}
    destinations = resolve(policy, plan['host'], port)
    if parse_egress(policy) is None and not all((getattr(ipaddress.ip_address(d[3][0]), 'ipv4_mapped', None) or ipaddress.ip_address(d[3][0])).is_loopback for d in destinations):
        raise ScanError('direct template scan restricted to loopback')
    binary = shutil.which('nuclei')
    if binary is None:
        return {**base, 'status': 'nuclei_unavailable'}
    relay = _Relay(('127.0.0.1', 0), _RelayHandler)
    relay.policy, relay.host, relay.port, relay.scheme = policy, plan['host'], port, url.scheme
    relay.destination, relay.deadline = destinations[0], deadline
    relay.allowed = set(pair for r in reviewed for pair in r['requests'])
    relay.budget = sum(len(r['requests']) for r in reviewed)
    relay.count, relay.next_request, relay.rate = 0, 0.0, plan['requests_per_second']
    relay.errors, relay.lock = [], threading.Lock()
    local_target = f'http://127.0.0.1:{relay.server_port}'
    thread = threading.Thread(target=relay.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix='yf-nuclei-') as temporary:
            root = Path(temporary)
            config = root / 'config.yaml'
            config.write_text('{}\n')
            template_args = []
            for index, review in enumerate(reviewed):
                path = root / f'template-{index}.yaml'
                path.write_text(json.dumps(review['template']))
                template_args.extend(['-t', str(path)])
            # The relay is authoritative for fractional rates; CLI receives a
            # conservative nonzero integer/duration, never int(0.1)==0.
            rate = plan['requests_per_second']
            duration = max(1, math.ceil(1 / rate))
            cmd = [binary, '-u', local_target, *template_args, '-config', str(config),
                   '-jsonl', '-silent', '-nc', '-no-interactsh', '-duc', '-no-stdin', '-no-httpx',
                   '-disable-redirects', '-disable-clustering', '-omit-raw', '-omit-template',
                   '-timeout', '10', '-retries', '0', '-c', '1', '-bs', '1',
                   '-rate-limit', str(max(1, math.floor(rate))), '-rate-limit-duration', f'{duration}s']
            # Isolated HOME/config prevents inherited reporting/auth/proxy setup.
            env = {k: v for k, v in os.environ.items() if k in ('PATH', 'LANG', 'LC_ALL', 'TMPDIR')}
            env.update({'HOME': temporary, 'XDG_CONFIG_HOME': temporary,
                        'DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD': 'true'})
            try:
                captured = run_bounded(cmd, deadline_monotonic=deadline, env=env, cwd=temporary)
            except OSError:
                return {**base, 'status': 'error', 'diagnostic': 'spawn_failed'}
    finally:
        relay.shutdown()
        relay.server_close()
        thread.join()
    matches, errors = _parse_matches(captured['stdout'], reviewed, local_target, target, relay.allowed)
    status = 'completed_with_parse_errors' if errors else 'completed'
    if relay.count != relay.budget:
        status = 'incomplete'
    if relay.errors:
        status = 'transport_error'
    if captured['stdout_truncated'] or captured['stderr_truncated']:
        status = 'output_limit'
    if captured['returncode'] != 0:
        status = 'error'
    if captured['timed_out'] or time.monotonic() >= deadline:
        status = 'timeout'
    return {**base, 'status': status, 'matches': matches, 'match_count': len(matches),
            'parse_error_count': errors, 'capture': capture_metadata(captured),
            'request_count': relay.count, 'transport_error_count': len(relay.errors),
            'partial': status != 'completed', 'limitations': ['Reviewed HTTP subset only; candidate matches, not verified vulnerabilities']}


def _parse_matches(raw, reviewed, local_target, target, allowed):
    matches, errors = [], 0
    ids = {r['id'] for r in reviewed}
    local = urlsplit(local_target)
    original = urlsplit(target)
    paths = {path for _, path in allowed}
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict) or not isinstance(entry.get('template-id'), str) or entry['template-id'] not in ids or entry.get('type') != 'http':
                raise ValueError
            info = entry.get('info')
            if not isinstance(info, dict) or info.get('severity') not in ('info', 'low', 'medium', 'high', 'critical', 'unknown'):
                raise ValueError
            value = entry.get('matched-at')
            if not isinstance(value, str) or len(value) > 8192:
                raise ValueError
            parsed = urlsplit(value)
            if parsed.scheme != 'http' or parsed.hostname != local.hostname or parsed.port != local.port or parsed.path not in paths:
                raise ValueError
            host = entry.get('host')
            if host != local.hostname or entry.get('port') != str(local.port):
                raise ValueError
            found = urlsplit(entry['matched-at'])
            if found.path not in paths:
                raise ValueError
            display = urlunsplit((original.scheme, original.netloc, found.path, '', ''))
            matches.append({'template_id': entry['template-id'], 'matched_at': sanitize_url(display),
                            'host': sanitize_url(target), 'severity': info['severity'], 'vulnerability_verified': False})
        except (ValueError, TypeError, KeyError, AttributeError):
            errors += 1
    return matches, errors


def main():
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--output')
    args = parser.parse_args()
    try:
        result = execute_scan(json.loads(Path(args.policy).read_text()), args.target)
        output = json.dumps(result, indent=2, sort_keys=True)
        if args.output:
            from yf_tools.report_artifact import save
            save(args.output, result)
        else:
            print(output)
    except (OSError, ValueError):
        print('nuclei_scan: invalid policy, target or output', file=sys.stderr)
        return 1
    return 0 if result['status'] == 'completed' else 3


if __name__ == '__main__':
    raise SystemExit(main())
