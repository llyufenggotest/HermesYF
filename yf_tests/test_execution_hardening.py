"""Hardening regressions: all real sockets are loopback-only fixtures."""
import hashlib
import tempfile
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import importlib.util
import sys
import time
from datetime import datetime, timedelta, timezone
import json
import socket
import select
import struct
import errno
import socketserver
import threading
import unittest
from unittest.mock import patch

from yf_tools.assessment_plan import PlanError
from yf_tools.http_baseline import inspect


class ConnectTrap(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class RejectConnect(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.seen.append(self.rfile.readline().decode().strip())
        while self.rfile.readline() not in (b'\r\n', b'\n', b''):
            pass
        self.wfile.write(b'HTTP/1.1 502 fixture\r\nContent-Length: 0\r\n\r\n')


class ForwardConnect(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode().strip()
        self.server.seen.append(line)
        while self.rfile.readline() not in (b'\r\n', b'\n', b''):
            pass
        authority = line.split()[1]
        host, port = authority.rsplit(':', 1)
        if host != '127.0.0.1':
            return
        upstream = socket.socket()
        try:
            upstream.connect((host, int(port)))
            self.wfile.write(b'HTTP/1.1 200 OK\r\n\r\n')
            self.wfile.flush()
            for _ in range(100):
                readable, _, _ = select.select([upstream, self.connection], [], [], 0.1)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (self.connection if source is upstream else upstream).sendall(data)
        except OSError:
            self.wfile.write(b'HTTP/1.1 502 fixture\r\nContent-Length: 0\r\n\r\n')
        finally:
            upstream.close()


class SocksRefused(socketserver.StreamRequestHandler):
    def handle(self):
        self.rfile.read(3)
        self.wfile.write(b'\x05\x00')
        self.wfile.flush()
        request = self.rfile.read(10)
        self.server.seen.append(request)
        self.wfile.write(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')


def policy(test='http_baseline', **extra):
    return {'targets': ['127.0.0.1'], 'allowed_tests': [test],
            'requests_per_second': 10, 'http_ports': [80], 'http_paths': ['/'], **extra}


def template_fixture(root, **extra):
    content = {'id': 'fixture-marker', 'info': {'name': 'Fixture marker', 'author': 'fixture', 'severity': 'info'},
               'http': [{'method': 'GET', 'path': ['{{BaseURL}}/marker'],
                         'matchers': [{'type': 'word', 'part': 'body', 'words': ['fixture-marker']}]}]}
    raw = json.dumps(content).encode()
    (root / 'marker.json').write_bytes(raw)
    return policy('template_scan', approved_template_dir=str(root), nuclei_templates=['marker.json'],
                  nuclei_template_hashes={'marker.json': hashlib.sha256(raw).hexdigest()},
                  allow_direct_loopback=True, http_paths=['/', '/marker'], **extra)


class TemplateHardeningTests(unittest.TestCase):
    def test_symlink_hash_type_and_derived_path_fail_closed(self):
        from yf_tools.nuclei_scan import validate_policy, ScanError
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            p = template_fixture(root)
            p['http_paths'] = ['/']
            with self.assertRaises(ScanError):
                validate_policy(p, 'http://127.0.0.1/')
            p['http_paths'].append('/marker')
            p['nuclei_template_hashes']['marker.json'] = '0'*64
            with self.assertRaises(ScanError):
                validate_policy(p, 'http://127.0.0.1/')
            p = template_fixture(root)
            (root / 'outside.json').write_bytes((root / 'marker.json').read_bytes())
            (root / 'marker.json').unlink()
            (root / 'marker.json').symlink_to(root / 'outside.json')
            with self.assertRaises(ScanError):
                validate_policy(p, 'http://127.0.0.1/')
            (root / 'marker.json').unlink()
            p = template_fixture(root)
            value = json.loads((root / 'marker.json').read_text())
            value['dns'] = [{'name': '{{FQDN}}'}]
            raw = json.dumps(value).encode()
            (root / 'marker.json').write_bytes(raw)
            p['nuclei_template_hashes']['marker.json'] = hashlib.sha256(raw).hexdigest()
            with self.assertRaises(ScanError):
                validate_policy(p, 'http://127.0.0.1/')

    def test_nuclei_schema_partial_error_and_fractional_rate(self):
        from yf_tools.nuclei_scan import execute_scan
        with tempfile.TemporaryDirectory() as directory:
            p = template_fixture(Path(directory), requests_per_second=0.1)
            def output(argv, **kwargs):
                local = argv[argv.index('-u')+1]
                parsed = __import__('urllib.parse', fromlist=['urlsplit']).urlsplit(local)
                line = json.dumps({'template-id': 'fixture-marker', 'type': 'http',
                    'host': '127.0.0.1', 'port': str(parsed.port),
                    'matched-at': local+'/marker?token=SYNTHETIC_MARKER',
                    'info': {'severity': 'info'}}).encode()
                return {'stdout': line+b'\n{}\n', 'stderr': b'SECRET_STDERR', 'returncode': 7,
                        'timed_out': False, 'stdout_truncated': False, 'stderr_truncated': False,
                        'stdout_bytes': len(line)+4, 'stderr_bytes': 13}
            with patch('yf_tools.nuclei_scan.run_bounded', side_effect=output) as run:
                result = execute_scan(p, 'http://127.0.0.1/')
            self.assertEqual(result['status'], 'error')
            self.assertEqual(len(result['matches']), 1)
            self.assertEqual(result['parse_error_count'], 1)
            self.assertNotIn('SYNTHETIC_MARKER', json.dumps(result))
            self.assertNotIn('SECRET_STDERR', json.dumps(result))
            argv = run.call_args.args[0]
            self.assertEqual(argv[argv.index('-rate-limit')+1], '1')
            self.assertEqual(argv[argv.index('-rate-limit-duration')+1], '10s')

    def test_zero_request_nuclei_success_is_not_completed(self):
        from yf_tools.nuclei_scan import execute_scan
        with tempfile.TemporaryDirectory() as directory:
            p = template_fixture(Path(directory))
            captured = {'stdout': b'', 'stderr': b'', 'returncode': 0, 'timed_out': False,
                        'stdout_truncated': False, 'stderr_truncated': False, 'stdout_bytes': 0, 'stderr_bytes': 0}
            with patch('yf_tools.nuclei_scan.run_bounded', return_value=captured):
                result = execute_scan(p, 'http://127.0.0.1/')
            self.assertEqual(result['status'], 'incomplete')

    def _assert_inflight_deadline(self, *, scan_seconds=3.0, startup_delay=0.0, relay_client=False):
        """Separate real Nuclei startup from the 0.3s relay cancellation case.

        Never reset the wrapper's absolute deadline on request arrival. Allow
        startup time, prove a body is in flight, then require EOF at that same
        deadline. A missing request is a startup failure, not a connection leak.
        """
        from yf_tools.nuclei_scan import execute_scan, run_bounded
        started, closed, stop = (threading.Event() for _ in range(3))
        observed, outcome, failures = {}, [], []

        class SlowBody(BaseHTTPRequestHandler):
            def do_GET(self):
                observed.update(started_at=time.monotonic(), path=self.path)
                try:
                    self.send_response(200)
                    self.send_header('Content-Length', '1000000')
                    self.end_headers()
                    self.wfile.write(b'x')
                    self.wfile.flush()
                    started.set()
                    while not stop.is_set():
                        # Observe EOF directly, rather than waiting for a later
                        # write to fail after the peer's TCP buffers drain.
                        readable, _, _ = select.select([self.connection], [], [], 0.02)
                        if readable and not self.connection.recv(1):
                            observed['closed_at'] = time.monotonic()
                            closed.set()
                            return
                        self.wfile.write(b'x')
                        self.wfile.flush()
                except OSError:
                    observed['closed_at'] = time.monotonic()
                    closed.set()

            def log_message(self, *args): pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), SlowBody)
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        worker = None
        try:
            with tempfile.TemporaryDirectory() as directory:
                p = template_fixture(Path(directory), http_ports=[server.server_port],
                                     scan_timeout_seconds=scan_seconds)
                # Capture the actual deadline passed to the real subprocess;
                # this also permits controlled startup latency without mocks
                # returning fabricated scanner results.
                def capture(argv, **kwargs):
                    observed['deadline'] = kwargs['deadline_monotonic']
                    if startup_delay:
                        time.sleep(startup_delay)
                    if relay_client:
                        # Exercise the same real relay/socket/subprocess path
                        # without depending on Nuclei's startup fitting in 0.3s.
                        local = argv[argv.index('-u') + 1]
                        argv = [sys.executable, '-c',
                                'import http.client,sys; from urllib.parse import urlsplit; '
                                'u=urlsplit(sys.argv[1]); c=http.client.HTTPConnection(u.hostname,u.port); '
                                'c.request("GET","/marker"); c.getresponse().read()', local]
                    return run_bounded(argv, **kwargs)

                def scan():
                    try:
                        outcome.append(execute_scan(p, f'http://127.0.0.1:{server.server_port}/'))
                    except BaseException as exc:
                        failures.append(exc)

                with patch('yf_tools.nuclei_scan.run_bounded', side_effect=capture):
                    worker = threading.Thread(target=scan, daemon=True)
                    worker.start()
                    self.assertTrue(started.wait(scan_seconds),
                                    f'Nuclei did not start a target body before deadline: {outcome}, {failures}')
                    self.assertEqual(observed['path'], '/marker')
                    self.assertLess(observed['started_at'], observed['deadline'])
                    self.assertFalse(closed.is_set(), 'fixture did not establish a live body')
                    # Keep the original strict 0.4s post-deadline close bound.
                    close_budget = max(0, observed['deadline'] + 0.4 - time.monotonic())
                    self.assertTrue(closed.wait(close_budget),
                                    f'upstream body connection survived absolute deadline: {observed}')
                    worker.join(max(0, observed['deadline'] + 0.4 - time.monotonic()))
                    self.assertFalse(worker.is_alive(), 'execute_scan outlived deadline cleanup bound')
                    self.assertEqual(failures, [])
                    self.assertEqual(outcome[0]['status'], 'timeout', outcome)
                    self.assertEqual(outcome[0]['request_count'], 1)
                    self.assertGreaterEqual(observed['closed_at'], observed['deadline'] - 0.02,
                                            'upstream closed before the absolute deadline')
                    self.assertLessEqual(observed['closed_at'], observed['deadline'] + 0.4)
                    return observed
        finally:
            stop.set()
            if worker is not None:
                worker.join(scan_seconds + 1)
            server.shutdown(); server.server_close(); thread.join()

    def test_relay_deadline_closes_inflight_slow_body(self):
        self._assert_inflight_deadline()

    def test_slow_nuclei_startup_still_exercises_inflight_cancellation(self):
        # The former 0.3s test failed without sending anything in this case.
        self._assert_inflight_deadline(startup_delay=0.35)

    def test_short_relay_deadline_closes_proven_inflight_body(self):
        self._assert_inflight_deadline(scan_seconds=0.3, relay_client=True)

    def test_inflight_deadline_oracle_rejects_disabled_cancellation(self):
        # Fault control: scanner termination alone must not pass the upstream
        # cancellation assertion. Cleanup stops the body after the failed check.
        with patch('yf_tools.nuclei_scan.threading.Timer'):
            with self.assertRaisesRegex(AssertionError, 'upstream body connection survived absolute deadline'):
                self._assert_inflight_deadline()

    def test_nuclei_startup_deadline_without_request_is_not_inflight(self):
        from yf_tools.nuclei_scan import execute_scan, run_bounded
        seen = []
        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.end_headers()
            def log_message(self, *args): pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Target)
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                p = template_fixture(Path(directory), http_ports=[server.server_port], scan_timeout_seconds=0.3)
                def stalled_startup(argv, **kwargs):
                    # A real subprocess held before its first HTTP request.
                    return run_bounded([sys.executable, '-c', 'import time; time.sleep(30)'], **kwargs)
                start = time.monotonic()
                with patch('yf_tools.nuclei_scan.run_bounded', side_effect=stalled_startup):
                    result = execute_scan(p, f'http://127.0.0.1:{server.server_port}/')
                self.assertLess(time.monotonic() - start, 0.7)
            self.assertEqual(result['status'], 'timeout', result)
            self.assertTrue(result['capture']['timed_out'])
            self.assertEqual(result['request_count'], 0)
            self.assertEqual(seen, [])
        finally:
            server.shutdown(); server.server_close(); thread.join()

    def test_real_nuclei_routes_through_configured_connect_proxy(self):
        from yf_tools.nuclei_scan import execute_scan
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'fixture-marker')
            def log_message(self, *args):
                pass
        target = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        proxy = ConnectTrap(('127.0.0.1', 0), ForwardConnect)
        proxy.seen = []
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (target, proxy)]
        for thread in threads: thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                p = template_fixture(Path(directory), http_ports=[target.server_port],
                    egress=f'http://127.0.0.1:{proxy.server_address[1]}')
                result = execute_scan(p, f'http://127.0.0.1:{target.server_port}/')
            self.assertEqual(result['status'], 'completed', result)
            self.assertEqual(len(result['matches']), 1)
            self.assertEqual(proxy.seen, [f'CONNECT 127.0.0.1:{target.server_port} HTTP/1.1'])
        finally:
            for server in (target, proxy): server.shutdown(); server.server_close()
            for thread in threads: thread.join()

    def test_real_nuclei_marker_is_bound_to_template_and_path(self):
        from yf_tools.nuclei_scan import execute_scan
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.seen.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'fixture-marker')
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.seen = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                p = template_fixture(Path(directory), http_ports=[server.server_port])
                result = execute_scan(p, f'http://127.0.0.1:{server.server_port}/')
            self.assertEqual(result['status'], 'completed', result)
            self.assertEqual([m['template_id'] for m in result['matches']], ['fixture-marker'])
            self.assertEqual(server.seen, ['/marker'])
            self.assertFalse(result['matches'][0]['vulnerability_verified'])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


class NmapHardeningTests(unittest.TestCase):
    def test_proxy_never_spawns_nmap(self):
        from yf_tools.nmap_baseline import scan
        with patch('subprocess.Popen') as spawn, patch('yf_tools.nmap_baseline.connect_tcp', side_effect=OSError('fixture')):
            result = scan(policy('port_scan', port_scan_ports=[80], egress='http://127.0.0.1:7890'), '127.0.0.1')
        self.assertEqual(result['status'], 'transport_error')
        self.assertEqual(result['engine'], 'proxied_tcp_connect')
        spawn.assert_not_called()

    def test_real_proxy_tcp_engine_not_nmap_and_failures_not_closed(self):
        from yf_tools.nmap_baseline import scan
        for handler, expected in ((ForwardConnect, 'completed'), (RejectConnect, 'transport_error'), (SocksRefused, 'completed')):
            server = ConnectTrap(('127.0.0.1', 0), handler)
            server.seen = []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with socket.socket() as listener:
                    listener.bind(('127.0.0.1', 0))
                    listener.listen()
                    port = listener.getsockname()[1]
                    scheme = 'socks5' if handler is SocksRefused else 'http'
                    p = policy('port_scan', port_scan_ports=[port], allow_direct_loopback=True,
                               egress=f'{scheme}://127.0.0.1:{server.server_address[1]}')
                    result = scan(p, '127.0.0.1')
                self.assertEqual(result['status'], expected, result)
                self.assertEqual(result['engine'], 'proxied_tcp_connect')
                self.assertFalse(result['service_detection'])
                self.assertEqual(len(server.seen), 1)
                if expected == 'completed':
                    self.assertEqual(result['ports'][0]['state'], 'closed' if handler is SocksRefused else 'open')
                else:
                    self.assertEqual(result['ports'], [])
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_invalid_xml_never_clean_scan(self):
        from yf_tools.nmap_baseline import parse_nmap_xml
        for value in (b'<not_nmap/>', b'<nmaprun><host timedout="true"/></nmaprun>',
                      b'<nmaprun><host><ports><port portid="broken"/></ports></host></nmaprun>'):
            with self.subTest(value=value):
                self.assertNotEqual(parse_nmap_xml(value)['status'], 'completed')

    def test_real_loopback_nmap_identifies_listener(self):
        from yf_tools.nmap_baseline import scan
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            port = listener.getsockname()[1]
            result = scan(policy('port_scan', port_scan_ports=[port], allow_direct_loopback=True), '127.0.0.1')
        self.assertEqual(result['status'], 'completed', result)
        self.assertEqual([(x['port'], x['state']) for x in result['ports']], [(port, 'open')])
        self.assertEqual(result['engine'], 'nmap_tcp_connect')
        self.assertFalse(result['service_detection'])

    def test_nmap_sub_one_rate_is_preserved_and_dns_is_numeric(self):
        from yf_tools.nmap_baseline import scan
        xml = b'<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
        fake = {'stdout': xml, 'stderr': b'', 'stdout_bytes': len(xml), 'stderr_bytes': 0,
                'stdout_truncated': False, 'stderr_truncated': False, 'timed_out': False, 'returncode': 0}
        p = policy('port_scan', targets=['fixture.test'], port_scan_ports=[80], allow_direct_loopback=True,
                   dns_addresses={'fixture.test': ['127.0.0.1']}, allow_private_dns=True,
                   requests_per_second=0.1)
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', 80))]
        with patch('socket.getaddrinfo', return_value=answers), patch('yf_tools.nmap_baseline.run_bounded', return_value=fake) as run:
            result = scan(p, 'fixture.test')
        argv = run.call_args.args[0]
        self.assertEqual(argv[-1], '127.0.0.1')
        self.assertEqual(argv[argv.index('--max-rate')+1], '0.1')
        self.assertNotIn('-sV', argv)
        self.assertEqual(result['status'], 'completed')


class CaptureTests(unittest.TestCase):
    def test_bounded_capture_preserves_partial_output_on_deadline(self):
        self.assertIsNotNone(importlib.util.find_spec('yf_tools.execution_io'))
        io = importlib.import_module('yf_tools.execution_io')
        result = io.run_bounded([sys.executable, '-c',
            'import os,time; os.write(1,b"marker\\n"+b"x"*100000); os.write(2,b"y"*100000); time.sleep(5)'],
            deadline_monotonic=time.monotonic()+0.2, max_stdout_bytes=1024, max_stderr_bytes=512)
        self.assertTrue(result['timed_out'])
        self.assertEqual(len(result['stdout']), 1024)
        self.assertEqual(len(result['stderr']), 512)
        self.assertTrue(result['stdout'].startswith(b'marker\n'))
        self.assertTrue(result['stdout_truncated'])
        self.assertTrue(result['stderr_truncated'])

    def test_window_expired_before_request_sends_nothing(self):
        p = policy(allow_direct_loopback=True,
                   window_end=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat())
        with patch('socket.socket.connect') as connect:
            result = inspect(p, 'http://127.0.0.1/')
        connect.assert_not_called()
        self.assertEqual(result['status'], 'timeout')

    def test_unapproved_path_rejected_before_connect(self):
        with patch('socket.socket.connect') as connect, self.assertRaises(PlanError):
            inspect(policy(allow_direct_loopback=True), 'http://127.0.0.1/other')
        connect.assert_not_called()


class EgressTests(unittest.TestCase):
    def test_configured_proxy_failure_never_connects_target(self):
        server = ConnectTrap(('127.0.0.1', 0), RejectConnect)
        server.seen = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = inspect(policy(egress=f'http://127.0.0.1:{server.server_address[1]}'),
                             'http://127.0.0.1/')
            self.assertEqual(result['status'], 'transport_error')
            self.assertEqual(server.seen, ['CONNECT 127.0.0.1:80 HTTP/1.1'])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_no_implicit_direct_even_loopback(self):
        with self.assertRaises(PlanError):
            inspect(policy(), 'http://127.0.0.1/')

    def test_proxy_dns_uses_only_explicit_pin_without_resolver(self):
        from yf_tools.pinned_http import resolve
        p = policy(egress='http://127.0.0.1:7890', dns_addresses={'fixture.test': ['127.0.0.1']}, allow_private_dns=True)
        with patch('socket.getaddrinfo', side_effect=AssertionError('local DNS leak')):
            destinations = resolve(p, 'fixture.test', 80)
        self.assertEqual(destinations[0][3], ('127.0.0.1', 80))

    def test_proxy_slow_handshake_obeys_absolute_deadline(self):
        class Slow(socketserver.StreamRequestHandler):
            def handle(self):
                self.rfile.readline()
                for byte in b'HTTP/1.1 200 OK\r\n\r\n':
                    try:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                    except OSError:
                        break
                    time.sleep(0.04)
        server = ConnectTrap(('127.0.0.1', 0), Slow)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            started = time.monotonic()
            result = inspect(policy(egress=f'http://127.0.0.1:{server.server_address[1]}', scan_timeout_seconds=0.12), 'http://127.0.0.1/')
            elapsed = time.monotonic() - started
            self.assertEqual(result['status'], 'timeout')
            self.assertLess(elapsed, 0.35)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_slow_response_headers_cannot_extend_http_deadline(self):
        class SlowHeaders(socketserver.StreamRequestHandler):
            def handle(self):
                self.rfile.readline()
                for byte in b'HTTP/1.1 200 OK\r\nX-Fixture: slow\r\n\r\n':
                    try:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                    except OSError:
                        break
                    time.sleep(0.03)
        server = ConnectTrap(('127.0.0.1', 0), SlowHeaders)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            started = time.monotonic()
            result = inspect(policy(http_ports=[port], allow_direct_loopback=True, scan_timeout_seconds=0.12), f'http://127.0.0.1:{port}/')
            self.assertEqual(result['status'], 'timeout')
            self.assertLess(time.monotonic()-started, 0.35)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_proxy_endpoint_port_zero_is_rejected(self):
        from yf_tools.egress import parse_egress
        with self.assertRaises(PlanError):
            parse_egress({'egress': 'http://127.0.0.1:0'})

    def test_deadline_expired_before_nmap_dns_or_spawn(self):
        from yf_tools.nmap_baseline import scan
        p = policy('port_scan', port_scan_ports=[80], allow_direct_loopback=True,
                   targets=['fixture.test'], dns_addresses={'fixture.test': ['127.0.0.1']}, allow_private_dns=True)
        with patch('socket.getaddrinfo') as dns, patch('subprocess.Popen') as spawn:
            result = scan(p, 'fixture.test', deadline_monotonic=time.monotonic()-1)
        self.assertEqual(result['status'], 'timeout')
        dns.assert_not_called()
        spawn.assert_not_called()

    def test_low_level_connection_does_not_allow_implicit_direct(self):
        from yf_tools.pinned_http import PinnedHTTPConnection
        with patch('socket.socket.connect') as connect, self.assertRaises(PlanError):
            PinnedHTTPConnection('127.0.0.1', 80, (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ('127.0.0.1', 80))).connect()
        connect.assert_not_called()

    def test_core_api_requires_numeric_proxy_and_explicit_direct(self):
        spec = importlib.util.find_spec('yf_tools.egress')
        self.assertIsNotNone(spec, 'shared fail-closed egress API is missing')
        egress = importlib.import_module('yf_tools.egress')
        self.assertEqual(egress.parse_egress({'egress': 'http://127.0.0.1:7890'})['port'], 7890)
        for value in ('http://proxy.test:7890', 'http://u:p@127.0.0.1:7890', 'bad', ''):
            with self.subTest(value=value), self.assertRaises(PlanError):
                egress.parse_egress({'egress': value})
        self.assertIsNone(egress.parse_egress({'allow_direct_loopback': True}))
