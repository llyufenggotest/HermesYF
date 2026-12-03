"""Offline scope and recon regression tests; fake scanners never connect."""
import importlib
import importlib.util
import unittest
import contextlib
import io
import json
import os
import tempfile
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ScopeTests(unittest.TestCase):
    def scope(self):
        self.assertIsNotNone(importlib.util.find_spec('yf_tools.scope'), 'shared scope API missing')
        return importlib.import_module('yf_tools.scope')

    def test_host_normalization(self):
        scope = self.scope()
        for raw, expected in [
            ('HTTPS://EXAMPLE.TEST.:443/a?q=x', 'example.test'),
            ('bücher.test.', 'xn--bcher-kva.test'),
            ('[2001:db8::1]:443', '2001:db8::1'),
            ('2001:0db8::1', '2001:db8::1'),
            ('example.test:80', 'example.test'),
            ('http://u:p@example.test/', ''),
            ('https://example.test:bad/', ''),
            ('999.1.1.1', ''), ('../escape', ''),
            ('https://example.test\\@evil.test', ''),
            ('exam\nple.test', ''), ('example..test', ''),
            ('example.test..', ''), ('fe80::1%eth0', ''),
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(scope.normalize_host(raw), expected)

    def test_escaped_url_paths_are_not_host_scope_restrictions(self):
        scope = self.scope()
        self.assertEqual(scope.normalize_host('https://example.test/a%20b?q=%2f'), 'example.test')
        self.assertEqual(scope.normalize_host('https://exam%70le.test/'), '')

    def test_matching_and_forbidden_semantics(self):
        scope = self.scope()
        self.assertTrue(callable(getattr(scope, 'matches', None)), 'matches API missing')
        for target, entry, expected in [
            ('https://EXAMPLE.test./x', 'example.test', True),
            ('sub.example.test', 'example.test', False),
            ('example.test', '*.example.test', False),
            ('a.b.example.test', '*.example.test', True),
            ('example.test.evil', '*.example.test', False),
            ('http://example.test:80/y', 'https://example.test/path', True),
            ('192.0.2.9', '192.0.2.0/24', True),
            ('192.0.3.9', '192.0.2.0/24', False),
            ('http://[2001:db8::a]/', '2001:db8::/32', True),
            ('example.test', 'bad/24', False),
            ('https://u:p@example.test', 'example.test', False),
        ]:
            with self.subTest(target=target, entry=entry):
                self.assertEqual(scope.matches(target, entry), expected)
                self.assertEqual(scope.target_allowed(target, [entry]), expected)
        self.assertFalse(scope.target_allowed('example.test', []))
        self.assertFalse(scope.target_allowed('example.test', 'example.test'))
        self.assertTrue(scope.target_forbidden('child.denied.example.test', ['denied.example.test']))
        self.assertTrue(scope.target_forbidden('child.denied.example.test', ['https://denied.example.test/x']))
        self.assertFalse(scope.target_forbidden('denied.example.test', ['*.denied.example.test']))
        self.assertTrue(scope.target_forbidden('192.0.2.9', ['192.0.2.0/24']))
        self.assertFalse(scope.target_forbidden('ok.example.test', ['denied.example.test']))


class ReconTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('recon_under_test', ROOT / 'deploy-tools/recon_pipeline.py')
        assert spec is not None and spec.loader is not None
        self.recon = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.recon)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.out = self.base / 'out'
        self.contract = self.base / 'contract.json'
        self.cdata = {'kind': 'yf_task_contract', 'state': 'running',
                      'scope': ['audit.test', '*.audit.test'],
                      'forbidden': ['denied.audit.test'], 'egress': '127.0.0.1:7890',
                      'egress_socks5': '127.0.0.1:7890', 'evidence': []}
        self.contract.write_text(json.dumps(self.cdata))
        self.subs = 'denied.audit.test\nchild.denied.audit.test\nGOOD.audit.test.\nevil.test\n'
        self.http = json.dumps({'url': 'https://audit.test/', 'input': 'audit.test',
                                'status_code': 200, 'tech': ['nginx']})
        self.naabu_rc = 0
        self.inputs = {}

    def fake_run(self, cmd, *args, **kwargs):
        name = Path(cmd[0]).name
        if '-version' in cmd:
            return 0, 'offline-fixture', ''
        if name == 'subfinder':
            return 0, self.subs, ''
        flag = '-l' if name == 'httpx' else '-list'
        self.inputs[name] = Path(cmd[cmd.index(flag) + 1]).read_text().splitlines()
        if name == 'httpx':
            return 0, self.http, ''
        host = self.inputs[name][0]
        return self.naabu_rc, f'{host}:443\n', 'injected failure' if self.naabu_rc else ''

    def invoke(self, *extra):
        argv = ['recon', '-d', 'audit.test', '-o', str(self.out), '--contract', str(self.contract),
                '--ports', '--socks5', 'socks5://127.0.0.1:7890', *extra]
        with patch.object(self.recon, 'RECON_BASE', self.base), \
             patch.object(self.recon, 'tool', side_effect=lambda name: name), \
             patch.object(self.recon, 'run', side_effect=self.fake_run), \
             patch('sys.argv', argv), patch.dict(os.environ, {'HERMESYF_REPO': str(ROOT)}), \
             contextlib.redirect_stdout(io.StringIO()):
            return self.recon.main()

    def test_repo_root_is_script_relative_not_fixed_install(self):
        self.assertTrue(callable(getattr(self.recon, '_repo_root', None)), 'repo resolver missing')
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.recon._repo_root(), ROOT)
        with patch.dict(os.environ, {'HERMESYF_REPO': str(self.base / 'missing')}):
            with self.assertRaises(SystemExit):
                self.recon._repo_root()

    def test_all_generated_artifacts_registered_with_final_hashes(self):
        import hashlib
        self.assertEqual(self.invoke(), 0)
        summary = json.loads((self.out / 'summary.json').read_text())
        evidence = json.loads(self.contract.read_text())['evidence']
        registered = {Path(e['path']).name: e['sha256'] for e in evidence}
        files = {p.name for p in self.out.iterdir() if p.is_file()}
        self.assertEqual(set(registered), files)
        self.assertEqual(set(summary['artifacts']), files)
        for name, digest in registered.items():
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), digest)

    def test_private_permissions_independent_of_umask(self):
        old = os.umask(0)
        try:
            self.assertEqual(self.invoke(), 0)
        finally:
            os.umask(old)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        for p in self.out.iterdir():
            self.assertEqual(p.stat().st_mode & 0o777, 0o600, p.name)

    def test_output_symlinks_never_overwrite_other_files(self):
        self.out.mkdir()
        victim = self.base / 'victim'
        victim.write_text('unchanged')
        (self.out / 'hosts.txt').symlink_to(victim)
        with self.assertRaises((SystemExit, OSError, ValueError)):
            self.invoke()
        self.assertEqual(victim.read_text(), 'unchanged')
        self.assertNotIn('httpx', self.inputs)

    def test_registration_failure_is_reflected_in_final_summary(self):
        import subprocess
        import hashlib
        real_run = subprocess.run
        def injected(cmd, *args, **kwargs):
            if 'evidence' in cmd and str(self.out / 'ports.txt') in cmd:
                return subprocess.CompletedProcess(cmd, 7, '', 'injected evidence failure')
            return real_run(cmd, *args, **kwargs)
        with patch.object(self.recon.subprocess, 'run', side_effect=injected):
            self.assertEqual(self.invoke(), 1)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['status'], 'completed_with_errors')
        self.assertTrue(any('登记' in x for x in summary['errors']))
        data = json.loads(self.contract.read_text())
        ev = [x for x in data['evidence'] if Path(x['path']).name == 'summary.json'][-1]
        self.assertEqual(ev['sha256'], hashlib.sha256((self.out / 'summary.json').read_bytes()).hexdigest())

    def test_registration_success_is_read_back_not_assumed(self):
        import subprocess
        with patch.object(self.recon.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')):
            self.assertEqual(self.invoke(), 1)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['status'], 'completed_with_errors')
        self.assertTrue(any('登记' in x for x in summary['errors']))

    def test_cached_subdomains_are_filtered_registered_and_private(self):
        self.out.mkdir()
        (self.out / 'subs.txt').write_text(self.subs)
        (self.out / 'subs.txt').chmod(0o644)
        self.assertEqual(self.invoke('--skip-sub'), 0)
        self.assertEqual(self.inputs['httpx'], ['audit.test', 'good.audit.test'])
        evidence = json.loads(self.contract.read_text())['evidence']
        self.assertIn('subs.txt', {Path(e['path']).name for e in evidence})
        self.assertEqual((self.out / 'subs.txt').stat().st_mode & 0o777, 0o600)

    def test_cached_symlinks_and_missing_subdomains_fail_closed(self):
        self.out.mkdir()
        victim = self.base / 'victim'
        victim.write_text('audit.test')
        (self.out / 'subs.txt').symlink_to(victim)
        with self.assertRaises((SystemExit, OSError, ValueError)):
            self.invoke('--skip-sub')
        (self.out / 'subs.txt').unlink()
        self.assertEqual(self.invoke('--skip-sub'), 1)
        self.assertEqual(json.loads((self.out / 'summary.json').read_text())['status'], 'completed_with_errors')

    def test_ports_input_is_rebuilt_after_prior_tool_tampers(self):
        real_fake = self.fake_run
        def tamper(cmd, *args, **kwargs):
            result = real_fake(cmd, *args, **kwargs)
            if cmd[0] == 'httpx' and '-l' in cmd:
                (self.out / 'hosts.txt').write_text('evil.test\n')
            return result
        with patch.object(self, 'fake_run', side_effect=tamper):
            self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.inputs['naabu'], ['audit.test', 'good.audit.test'])

    def test_invalid_port_records_are_not_silently_accepted(self):
        real_fake = self.fake_run
        def invalid(cmd, *args, **kwargs):
            if cmd[0] == 'naabu' and '-list' in cmd:
                return 0, 'audit.test:443\nevil.test:22\naudit.test:99999\nnoise\n', ''
            return real_fake(cmd, *args, **kwargs)
        with patch.object(self, 'fake_run', side_effect=invalid):
            self.assertEqual(self.invoke(), 1)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['steps']['ports']['invalid_records'], 3)
        self.assertEqual((self.out / 'ports.txt').read_text(), 'audit.test:443\n')
        self.assertIn('evil.test', (self.out / 'naabu.stdout.txt').read_text())

    def test_contract_shape_and_malformed_forbidden_stop_before_tools(self):
        for data in [[], {'scope': ['audit.test']},
                     {**self.cdata, 'forbidden': ['bad/24']},
                     {**self.cdata, 'scope': ['audit.test', {}]}]:
            with self.subTest(data=data):
                self.contract.write_text(json.dumps(data))
                with self.assertRaises(SystemExit):
                    self.invoke()
                self.assertFalse(self.inputs)

    def test_summary_has_machine_readable_schema(self):
        self.assertEqual(self.invoke(), 0)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['kind'], 'recon_pipeline_run')
        self.assertEqual(summary['schema_version'], 1)
        self.assertEqual(summary['status'], 'completed')
        for step in ['subdomains', 'hosts', 'live', 'ports']:
            self.assertIn('status', summary['steps'][step])

    def test_exact_scope_records_children_without_scanning(self):
        self.cdata['scope'] = ['audit.test']
        self.contract.write_text(json.dumps(self.cdata))
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.inputs['httpx'], ['audit.test'])
        self.assertIn('good.audit.test.', (self.out / 'subs.txt').read_text())
        manifest = json.loads((self.out / 'scope-manifest.json').read_text())
        self.assertEqual(manifest['accepted'], ['audit.test'])
        self.assertTrue(any(x['reason'] == 'outside_scope' for x in manifest['rejected']))

    def test_skip_sub_ip_does_not_require_cache_or_subfinder(self):
        ip = '192.0.2.10'
        self.cdata['scope'] = ['192.0.2.0/24']
        self.contract.write_text(json.dumps(self.cdata))
        self.http = json.dumps({'url': f'http://{ip}/', 'status_code': 200})
        self.assertEqual(self.invoke('-d', ip, '--skip-sub'), 0)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['steps']['subdomains']['status'], 'skipped')
        self.assertEqual(self.inputs['httpx'], [ip])
        self.assertEqual(summary['exit_code'], 0)
        self.assertEqual(set(summary['artifact_paths']), {str(p) for p in self.out.iterdir()})

    def test_domain_validation_accepts_idna_ipv6_and_rejects_invalid_ip(self):
        self.assertEqual(self.recon._clean_domain('bücher.test.'), 'xn--bcher-kva.test')
        self.assertEqual(self.recon._clean_domain('2001:0db8::1'), '2001:db8::1')
        with self.assertRaises(SystemExit):
            self.recon._clean_domain('999.1.1.1')

    def test_failed_steps_keep_raw_diagnostics(self):
        real_fake = self.fake_run
        def failing(cmd, *args, **kwargs):
            if cmd[0] == 'subfinder' and '-d' in cmd:
                return 7, self.subs, 'subfinder diagnostics'
            if cmd[0] == 'httpx' and '-l' in cmd:
                return 8, self.http, 'httpx diagnostics'
            return real_fake(cmd, *args, **kwargs)
        with patch.object(self, 'fake_run', side_effect=failing):
            self.assertEqual(self.invoke(), 1)
        self.assertIn('subfinder diagnostics', (self.out / 'subfinder.stderr.txt').read_text())
        self.assertIn('denied.audit.test', (self.out / 'subfinder.stdout.txt').read_text())
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['steps']['subdomains']['status'], 'failed')
        self.assertEqual(summary['steps']['live']['status'], 'failed')
        self.assertEqual(summary['exit_code'], 1)

    def test_timeout_preserves_partial_stdout_and_stderr(self):
        import subprocess
        exc = subprocess.TimeoutExpired(['fake'], 1, output=b'partial output', stderr=b'partial diagnostic')
        with patch.object(self.recon.subprocess, 'run', side_effect=exc):
            rc, out, err = self.recon.run(['fake'], 1)
        self.assertEqual(rc, 124)
        self.assertEqual(out, 'partial output')
        self.assertIn('partial diagnostic', err)
        self.assertIn('timeout', err)

    def test_httpx_invalid_records_are_visible_and_not_published(self):
        for bad in ['not-json', '{}', '[]', 'null',
                    json.dumps({'url': 'https://audit.test/', 'status_code': '200'}),
                    json.dumps({'url': 'https://audit.test/', 'status_code': 200, 'tech': 'nginx'}),
                    json.dumps({'url': 'https://denied.audit.test/', 'status_code': 200}),
                    json.dumps({'url': 'https://evil.test/', 'status_code': 200}),
                    json.dumps({'url': 'https://unknown.audit.test/', 'status_code': 200}),
                    json.dumps({'url': 'https://audit.test/', 'input': 'evil.test', 'status_code': 200})]:
            with self.subTest(bad=bad):
                self.http = json.dumps({'url': 'https://audit.test/', 'status_code': 200, 'tech': []}) + '\n' + bad
                self.assertEqual(self.invoke(), 1)
                summary = json.loads((self.out / 'summary.json').read_text())
                self.assertEqual(summary['steps']['live']['invalid_records'], 1)
                self.assertEqual(summary['status'], 'completed_with_errors')
                self.assertEqual(len((self.out / 'live.jsonl').read_text().splitlines()), 1)
                self.assertIn(bad, (self.out / 'httpx.stdout.txt').read_text())

    def test_naabu_failure_propagates_with_partial_output(self):
        self.naabu_rc = 9
        self.assertEqual(self.invoke(), 1)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['status'], 'completed_with_errors')
        self.assertTrue(any('naabu' in x for x in summary['errors']))
        self.assertEqual(summary['steps']['ports']['rc'], 9)
        self.assertIn('audit.test:443', (self.out / 'ports.txt').read_text())

    def test_each_discovered_host_checked_for_http_and_ports(self):
        self.assertEqual(self.invoke(), 0)
        expected = ['audit.test', 'good.audit.test']
        self.assertEqual(self.inputs['httpx'], expected)
        self.assertEqual(self.inputs['naabu'], expected)
        summary = json.loads((self.out / 'summary.json').read_text())
        rejected = {(x['target'], x['reason']) for x in summary['rejected']}
        self.assertIn(('denied.audit.test', 'forbidden'), rejected)
        self.assertIn(('child.denied.audit.test', 'forbidden'), rejected)
        self.assertIn(('evil.test', 'outside_scope'), rejected)


if __name__ == '__main__':
    unittest.main()
