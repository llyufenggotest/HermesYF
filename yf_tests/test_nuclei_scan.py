"""Reviewed-template regression suite: real relay/tool fixtures, strict assertions."""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit


class SimpleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(self.path)
        self.send_response(200 if self.path == '/vulnerable' else 404)
        self.end_headers()
        if self.path == '/vulnerable':
            self.wfile.write(b'TEST_VULNERABLE_PATTERN')

    def log_message(self, *args):
        pass


def capture(stdout=b'', stderr=b'', returncode=0, timed_out=False):
    return {'stdout': stdout, 'stderr': stderr, 'returncode': returncode,
            'timed_out': timed_out, 'stdout_bytes': len(stdout), 'stderr_bytes': len(stderr),
            'stdout_truncated': False, 'stderr_truncated': False}


class NucleiScanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), SimpleHandler)
        self.server.seen = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f'http://127.0.0.1:{self.server.server_port}/'
        self.docs = []
        for index in range(2):
            document = {'id': f'test-vuln-{index+1}', 'info': {'name': 'Fixture', 'author': 'test', 'severity': 'high'},
                        'http': [{'method': 'GET', 'path': ['{{BaseURL}}/vulnerable'],
                                  'matchers': [{'type': 'word', 'part': 'body', 'words': ['TEST_VULNERABLE_PATTERN']}]}]}
            self.docs.append(document)
            (self.root / f'template{index+1}.yaml').write_text(json.dumps(document))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temporary.cleanup()

    def policy(self):
        names = ['template1.yaml', 'template2.yaml']
        return {'targets': ['127.0.0.1', 'example.test'], 'exclude': [], 'allowed_tests': ['template_scan'],
                'requests_per_second': 100, 'scan_timeout_seconds': 60,
                'approved_template_dir': str(self.root), 'nuclei_templates': names, 'max_templates': 100,
                'nuclei_template_hashes': {n: hashlib.sha256((self.root/n).read_bytes()).hexdigest() for n in names},
                'http_paths': ['/', '/vulnerable'], 'http_ports': [self.server.server_port],
                'allow_direct_loopback': True}

    def fake_scan(self, *, entries=None, result=None):
        """Command fixture, not a real scanner: exercises the real local relay."""
        def run(argv, **kwargs):
            local = urlsplit(argv[argv.index('-u')+1])
            for _ in range(argv.count('-t')):
                conn = http.client.HTTPConnection(local.hostname, local.port, timeout=3)
                conn.request('GET', '/vulnerable')
                response = conn.getresponse()
                response.read()
                conn.close()
            if result is not None:
                return result
            output = []
            for identifier, severity in entries or []:
                output.append(json.dumps({'template-id': identifier,
                    'matched-at': f'http://{local.netloc}/vulnerable?token=SYNTHETIC_MARKER',
                    'host': local.hostname, 'port': str(local.port), 'type': 'http',
                    'info': {'severity': severity}, 'request': 'SECRET_REQUEST_DATA',
                    'response': 'SECRET_RESPONSE_DATA', 'extracted-results': ['EXTRACTED_SECRET']}))
            return capture('\n'.join(output).encode())
        return run

    def test_requires_template_scan_in_allowed_tests(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); p['allowed_tests'] = ['http_baseline']
        with self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_requires_explicit_nuclei_templates_list(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); p['nuclei_templates'] = []
        with self.assertRaises(ScanError): execute_scan(p, self.target)
        del p['nuclei_templates']
        with self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_requires_approved_template_dir(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); del p['approved_template_dir']
        with self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_max_templates_enforced(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); p['max_templates'] = 1
        with self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_max_templates_default_100(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); del p['max_templates']; p['nuclei_templates'] = [f't{i}.yaml' for i in range(101)]
        with self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_templates_must_be_relative_paths(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        for name in ('/etc/passwd', '../other/template.yaml'):
            p = self.policy(); p['nuclei_templates'] = [name]
            with self.subTest(name=name), self.assertRaises(ScanError): execute_scan(p, self.target)

    def test_target_validated_via_build_plan(self):
        from yf_tools.nuclei_scan import execute_scan
        from yf_tools.assessment_plan import PlanError
        with self.assertRaises(PlanError): execute_scan(self.policy(), 'http://notinscope.test/')

    def test_scan_timeout_capped_at_300(self):
        from yf_tools.nuclei_scan import execute_scan
        p = self.policy(); p['scan_timeout_seconds'] = 500
        started = time.monotonic()
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan()) as run:
            result = execute_scan(p, self.target)
        run.assert_called_once()
        self.assertGreater(run.call_args.kwargs['deadline_monotonic'], started)
        self.assertLessEqual(run.call_args.kwargs['deadline_monotonic']-started, 300.01)
        self.assertEqual(result['status'], 'completed')

    def test_nuclei_missing_detected(self):
        from yf_tools.nuclei_scan import execute_scan
        with patch('yf_tools.nuclei_scan.shutil.which', return_value=None):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(result['status'], 'nuclei_unavailable')

    def test_nuclei_timeout_detected(self):
        from yf_tools.nuclei_scan import execute_scan
        with patch('yf_tools.nuclei_scan.run_bounded', return_value=capture(timed_out=True, returncode=-9)):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(result['status'], 'timeout')

    def test_nuclei_nonzero_exit_detected(self):
        from yf_tools.nuclei_scan import execute_scan
        with patch('yf_tools.nuclei_scan.run_bounded', return_value=capture(stderr=b'SECRET', returncode=7)):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['capture']['returncode'], 7)
        self.assertNotIn('SECRET', json.dumps(result))

    def test_empty_results_handled(self):
        from yf_tools.nuclei_scan import execute_scan
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan()):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['matches'], [])
        self.assertEqual(result['request_count'], 2)

    def test_subprocess_called_with_shell_false(self):
        # Exercise real shared capture, rather than checking a default on a mock.
        from yf_tools.execution_io import run_bounded
        import subprocess
        real = subprocess.Popen
        with patch('yf_tools.execution_io.subprocess.Popen', wraps=real) as spawn:
            result = run_bounded([sys.executable, '-c', 'print("fixture")'], deadline_monotonic=time.monotonic()+3)
        self.assertEqual(result['returncode'], 0)
        self.assertIs(spawn.call_args.kwargs['shell'], False)
        self.assertIs(spawn.call_args.kwargs['start_new_session'], True)

    def test_correct_nuclei_flags(self):
        from yf_tools.nuclei_scan import execute_scan
        p = self.policy(); p['requests_per_second'] = 5
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan()) as run:
            execute_scan(p, self.target)
        args = run.call_args.args[0]
        self.assertIn('nuclei', args[0])
        self.assertTrue(args[args.index('-u')+1].startswith('http://127.0.0.1:'))
        self.assertNotEqual(args[args.index('-u')+1], self.target.rstrip('/'))
        for flag in ('-jsonl', '-silent', '-no-interactsh', '-duc', '-no-stdin', '-disable-redirects', '-no-httpx', '-config'):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index('-timeout')+1], '10')
        self.assertEqual(args[args.index('-retries')+1], '0')
        self.assertEqual(args[args.index('-rate-limit')+1], '5')
        self.assertEqual(args.count('-t'), 2)

    def test_parse_jsonl_output(self):
        from yf_tools.nuclei_scan import execute_scan
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan(entries=[('test-vuln-1', 'high'), ('test-vuln-2', 'medium')])):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(len(result['matches']), 2)
        first = result['matches'][0]
        self.assertEqual(first['template_id'], 'test-vuln-1')
        self.assertEqual(first['matched_at'], self.target.rstrip('/')+'/vulnerable')
        self.assertEqual(first['host'], self.target)
        self.assertEqual(first['severity'], 'high')
        self.assertFalse(first['vulnerability_verified'])
        for secret in ('SECRET', 'EXTRACTED', 'SYNTHETIC_MARKER'):
            self.assertNotIn(secret, json.dumps(result))
        for match in result['matches']:
            for key in ('request', 'response', 'extracted-results'):
                self.assertNotIn(key, match)

    def test_rate_limit_from_policy(self):
        from yf_tools.nuclei_scan import execute_scan
        p = self.policy(); p['requests_per_second'] = 15
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan()) as run:
            execute_scan(p, self.target)
        args = run.call_args.args[0]
        self.assertEqual(args[args.index('-rate-limit')+1], '15')

    def test_no_arbitrary_user_flags(self):
        from yf_tools.nuclei_scan import execute_scan, ScanError
        p = self.policy(); p['nuclei_templates'] = ['test.yaml', '-enable-pprof', 'other.yaml']
        with patch('yf_tools.nuclei_scan.run_bounded') as run, self.assertRaises(ScanError):
            execute_scan(p, self.target)
        run.assert_not_called()

    def test_bounded_output_collection(self):
        from yf_tools.execution_io import run_bounded
        result = run_bounded([sys.executable, '-c', 'import os; os.write(1,b"x"*2000000)'],
                             deadline_monotonic=time.monotonic()+3, max_stdout_bytes=4096)
        self.assertEqual(len(result['stdout']), 4096)
        self.assertTrue(result['stdout_truncated'])
        self.assertEqual(result['stdout_bytes'], 2000000)

    def test_real_nuclei_with_custom_template(self):
        from yf_tools.nuclei_scan import execute_scan
        self.assertIsNotNone(shutil.which('nuclei'), 'real integration requires nuclei')
        p = self.policy(); p['nuclei_templates'] = ['template1.yaml']
        result = execute_scan(p, self.target)
        self.assertEqual(result['status'], 'completed', result)
        self.assertEqual(len(result['matches']), 1)
        match = next((m for m in result['matches'] if m['template_id'] == 'test-vuln-1'), None)
        self.assertIsNotNone(match)
        self.assertEqual(match['severity'], 'high')
        self.assertFalse(match['vulnerability_verified'])
        self.assertIn('127.0.0.1', match['host'])
        self.assertEqual(self.server.seen, ['/vulnerable'])

    def test_integration_with_scan_report(self):
        from yf_tools.nuclei_scan import execute_scan
        from yf_tools.scan_report import summarize
        with patch('yf_tools.nuclei_scan.run_bounded', side_effect=self.fake_scan(entries=[('test-vuln-1', 'medium')])):
            result = execute_scan(self.policy(), self.target)
        self.assertEqual(len(result['matches']), 1)
        converted = [{'template-id': m['template_id'], 'matched-at': m['matched_at'],
                      'info': {'severity': m['severity']}} for m in result['matches']]
        report = summarize(converted)
        self.assertIsInstance(report, dict)
        self.assertIn('test-vuln-1', json.dumps(report))
        for match in result['matches']:
            self.assertIn('template_id', match)
            self.assertIn('matched_at', match)
            self.assertIn('severity', match)
            self.assertFalse(match['vulnerability_verified'])


if __name__ == '__main__':
    unittest.main()
