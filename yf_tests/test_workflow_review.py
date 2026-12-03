"""Regression proofs for independent review workflow findings."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from yf_tools import workflow as wf


class WorkflowReviewTests(unittest.TestCase):
    target = 'http://127.0.0.1:8123/'

    def test_initialization_rejects_any_non_lock_content_without_changes(self):
        for name in ('contract.json', 'policy.json', 'unrelated.txt', 'old-evidence'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                path = Path(d) / name
                if name == 'old-evidence':
                    path.mkdir()
                    (path / 'raw.json').write_text('{"old":"evidence"}')
                else:
                    path.write_text('{"old":"evidence"}')
                before = {str(p.relative_to(d)): p.read_bytes() for p in Path(d).rglob('*') if p.is_file()}
                with patch('yf_tools.workflow.run', return_value={'status': 'completed_with_errors', 'coverage_complete': False}) as action:
                    with self.assertRaises(wf.WorkflowError):
                        wf.assess(self.target, d)
                action.assert_not_called()
                after = {str(p.relative_to(d)): p.read_bytes() for p in Path(d).rglob('*') if p.is_file() and p.name != '.workflow.lock'}
                self.assertEqual(before, after)

    def test_explicit_policy_duration_intersects_window_and_timeout(self):
        from datetime import datetime, timedelta, timezone
        for window, timeout in ((3600, None), (3600, 100), (1, .25)):
            with self.subTest(window=window, timeout=timeout), tempfile.TemporaryDirectory() as d:
                p = wf.make_policy(self.target, 'http://127.0.0.1:7890')
                end = datetime.now(timezone.utc) + timedelta(seconds=window)
                p['window_end'] = end.isoformat()
                p.pop('scan_timeout_seconds')
                if timeout is not None:
                    p['scan_timeout_seconds'] = timeout
                before = json.dumps(p, sort_keys=True)
                started = datetime.now(timezone.utc)
                with patch('yf_tools.workflow.run', return_value={'status': 'completed_with_errors', 'coverage_complete': False}) as action:
                    state = wf.assess(self.target, d, policy=p, duration=2)
                effective = action.call_args.args[0]
                actual_end = datetime.fromisoformat(effective['window_end'])
                self.assertLessEqual(actual_end, started + timedelta(seconds=2.1))
                self.assertLessEqual(actual_end, end)
                self.assertGreater(effective['scan_timeout_seconds'], 0)
                self.assertLessEqual(effective['scan_timeout_seconds'], 2)
                if timeout is not None:
                    self.assertLessEqual(effective['scan_timeout_seconds'], timeout)
                self.assertEqual(json.dumps(p, sort_keys=True), before)
                self.assertEqual(json.loads((Path(d) / 'policy.json').read_text()), effective)
                self.assertEqual(state['policy_sha256'], wf._payload_digest(effective))

    def _delivered(self, directory):
        # Exercise real runner/contract registration; only the network executor
        # is replaced in these artifact-drift tests. Loopback runs are separate.
        with patch('yf_tools.assessment_run.execute_task', side_effect=lambda policy, target, task: {'status': 'observed', 'target': target, 'task_type': task}):
            state = wf.assess(self.target, directory)
        self.assertEqual(state['state'], 'delivered', state)
        return state

    def test_resume_rejects_contract_seal_drift(self):
        from yf_tools import task_contract as tc
        for field, value in (('target', 'http://unrelated.example/'), ('scope', ['unrelated.example']), ('task', 'changed outside snapshot fields'), ('snapshot_sha256', '0' * 64)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as d:
                self._delivered(d)
                path = Path(d) / 'contract.json'
                c = tc.load(path)
                c[field] = value
                tc.save(path, c)
                with patch('yf_tools.workflow.run') as action, self.assertRaises(wf.WorkflowError):
                    wf.assess(self.target, d, resume=True)
                action.assert_not_called()

    def test_resume_rejects_rehashed_report_cross_artifact_binding_drift(self):
        import hashlib
        mutations = (
            lambda r: r.update(target='http://unrelated.example/'),
            lambda r: r.update(policy_sha256='0' * 64),
            lambda r: r.update(targets_sha256='0' * 64),
            lambda r: r.update(planned_items_sha256='0' * 64),
            lambda r: r['assessment'].update(targets=['http://unrelated.example/']),
            lambda r: r['assessment'].update(policy_sha256='0' * 64),
            lambda r: r['assessment'].update(selected_tasks=['template_scan']),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as d:
                state = self._delivered(d)
                report_path = Path(state['report_path'])
                report = json.loads(report_path.read_text())
                mutate(report)
                report_path.write_text(json.dumps(report))
                # Updating only the outer report hash cannot legitimate a mismatch.
                state['report_sha256'] = hashlib.sha256(report_path.read_bytes()).hexdigest()
                from yf_tools import task_contract as tc
                contract_path = Path(d) / 'contract.json'
                c = tc.load(contract_path)
                for evidence in c['evidence']:
                    if evidence['path'] == str(report_path):
                        evidence['sha256'] = state['report_sha256']
                c['snapshot_sha256'] = tc._snapshot_hash(c)
                tc.save(contract_path, c)
                state['contract_sha256'] = hashlib.sha256(contract_path.read_bytes()).hexdigest()
                (Path(d) / 'workflow.json').write_text(json.dumps(state))
                with patch('yf_tools.workflow.run') as action, self.assertRaises(wf.WorkflowError):
                    wf.assess(self.target, d, resume=True)
                action.assert_not_called()

    def test_resume_rejects_resealed_contract_target_binding_drift(self):
        from yf_tools import task_contract as tc
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            state = self._delivered(d)
            path = Path(d) / 'contract.json'
            c = tc.load(path)
            c['target'] = 'http://unrelated.example/'
            c['snapshot_sha256'] = tc._snapshot_hash(c)
            tc.save(path, c)
            state['contract_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            (Path(d) / 'workflow.json').write_text(json.dumps(state))
            with patch('yf_tools.workflow.run') as action, self.assertRaises(wf.WorkflowError):
                wf.assess(self.target, d, resume=True)
            action.assert_not_called()

    def test_preparing_interruption_becomes_unknown_without_retry(self):
        with tempfile.TemporaryDirectory() as d:
            state = {'kind': 'yf_workflow', 'target': self.target, 'state': 'preparing', 'attempts': []}
            (Path(d) / 'workflow.json').write_text(json.dumps(state))
            with patch('yf_tools.workflow.run') as action:
                resumed = wf.assess(self.target, d, resume=True)
                repeated = wf.assess(self.target, d, resume=True)
            action.assert_not_called()
            self.assertEqual(resumed['state'], 'unknown')
            self.assertEqual(repeated['state'], 'unknown')
            self.assertEqual(json.loads((Path(d) / 'workflow.json').read_text())['state'], 'unknown')

    def test_registration_failure_keeps_orphan_in_partial_manifest_without_retry(self):
        from yf_tools import task_contract as tc
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            original_save = tc.save
            def fail_result_save(path, data):
                if any('result-' in e['path'] for e in data.get('evidence', [])):
                    raise OSError('injected result registration failure')
                return original_save(path, data)
            # Fault injection at the publication -> contract save boundary.
            def result_then_fail(policy, targets, tasks=None, contract=None):
                c = tc.load(contract)
                evidence_dir = Path(contract).parent / 'contract.evidence'
                evidence_dir.mkdir()
                evidence_path = evidence_dir / 'result-review.json'
                wf.publish(evidence_path, {'status': 'task_error', 'target': targets[0], 'task_type': tasks[0]})
                tc.add_evidence(c, str(evidence_path), kind='raw')
                tc.save(contract, c)
            with patch('yf_tools.task_contract.save', side_effect=fail_result_save), patch('yf_tools.workflow.run', side_effect=result_then_fail):
                state = wf.assess(self.target, d)
            self.assertEqual(state['state'], 'blocked')
            self.assertIn('partial_manifest_path', state)
            path = Path(state['partial_manifest_path'])
            manifest = json.loads(path.read_text())
            self.assertEqual(manifest['kind'], 'yf_workflow_partial_manifest')
            self.assertFalse(manifest['retry_safe'])
            self.assertEqual(manifest['target'], self.target)
            self.assertEqual(len(manifest['attempts']), 1)
            self.assertIn('injected result registration failure', manifest['error'])
            orphans = [e for e in manifest['orphan_artifacts'] if Path(e['path']).name.startswith('result-')]
            self.assertEqual(len(orphans), 1, manifest)
            self.assertEqual(orphans[0]['sha256'], hashlib.sha256(Path(orphans[0]['path']).read_bytes()).hexdigest())
            self.assertEqual(manifest['coverage'].get('done', 0), 0)
            with patch('yf_tools.workflow.run') as action:
                resumed = wf.assess(self.target, d, resume=True)
            action.assert_not_called()
            self.assertEqual(resumed['state'], 'blocked')

    def test_unexpected_registration_exception_still_emits_partial_manifest(self):
        from yf_tools import task_contract as tc
        with tempfile.TemporaryDirectory() as d:
            original_save = tc.save
            def fail_report_save(path, data):
                if any(Path(e['path']).name == 'report.json' for e in data.get('evidence', [])):
                    raise RuntimeError('unexpected report registration exception')
                return original_save(path, data)
            with patch('yf_tools.task_contract.save', side_effect=fail_report_save), patch('yf_tools.workflow.run', return_value={'status': 'completed_with_errors', 'coverage_complete': False}):
                state = wf.assess(self.target, d)
            manifest = json.loads(Path(state['partial_manifest_path']).read_text())
            self.assertEqual(state['state'], 'blocked')
            self.assertEqual(state['report_path'], str(Path(d) / 'report.json'))
            self.assertTrue(any(Path(e['path']).name == 'report.json' for e in manifest['orphan_artifacts']))
            self.assertIn('unexpected report registration exception', manifest['error'])

    def test_report_exposes_unsupported_discovery_and_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            state = self._delivered(d)
            report = json.loads(Path(state['report_path']).read_text())
            for key in ('subdomain_enumeration', 'unlisted_ports', 'unlisted_paths', 'authenticated_testing', 'business_logic'):
                self.assertIn(key, state['not_tested'])
                self.assertIn(key, report['not_tested'])
                self.assertTrue(report['not_tested'][key])
            self.assertFalse(report['vulnerability_verified'])

    def test_lock_only_directory_can_initialize(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / '.workflow.lock').touch()
            with patch('yf_tools.workflow.run', return_value={'status': 'completed_with_errors', 'coverage_complete': False}):
                state = wf.assess(self.target, d)
            self.assertEqual(state['state'], 'blocked')
            self.assertTrue((Path(d) / 'contract.json').is_file())


class WorkflowReviewRealTests(unittest.TestCase):
    def test_real_loopback_success_and_registration_failure_are_recoverable(self):
        import hashlib
        import os
        import threading
        from yf_tests.test_workflow_real import TargetServer, ConnectProxy, Handler, Tunnel
        from yf_tools import task_contract as tc
        target = TargetServer(('127.0.0.1', 0), Handler)
        proxy = ConnectProxy(('127.0.0.1', 0), Tunnel)
        for server in (target, proxy):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            evidence_root = os.environ.get('WORKFLOW_REVIEW_ARTIFACT_DIR')
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(tempfile.mkdtemp(prefix='loopback-', dir=evidence_root)) if evidence_root else Path(temporary)
                url = f'http://127.0.0.1:{target.server_port}/'
                proxy_url = f'http://127.0.0.1:{proxy.server_address[1]}'
                policy = wf.make_policy(url, proxy_url, duration=300)
                state = wf.assess(url, root / 'success', proxy=proxy_url, policy=policy, duration=10)
                self.assertEqual(state['state'], 'delivered', state)
                report = json.loads(Path(state['report_path']).read_text())
                self.assertEqual(report['assessment']['input_policy_sha256'], state['policy_sha256'])
                self.assertEqual(tc._sha256(root / 'success' / 'contract.json'), state['contract_sha256'])
                self.assertGreaterEqual(len(proxy.requests), 2)
                original_save = tc.save
                def fail_result_save(path, data):
                    if any(Path(e['path']).name.startswith('result-') for e in data.get('evidence', [])):
                        raise OSError('loopback result registration failure')
                    return original_save(path, data)
                with patch('yf_tools.task_contract.save', side_effect=fail_result_save):
                    failed = wf.assess(url, root / 'failure', proxy=proxy_url, duration=10)
                self.assertEqual(failed['state'], 'blocked', failed)
                manifest = json.loads(Path(failed['partial_manifest_path']).read_text())
                orphans = [e for e in manifest['orphan_artifacts'] if Path(e['path']).name.startswith('result-')]
                self.assertEqual(len(orphans), 1, manifest)
                self.assertEqual(orphans[0]['sha256'], hashlib.sha256(Path(orphans[0]['path']).read_bytes()).hexdigest())
                count = len(proxy.requests)
                self.assertEqual(wf.assess(url, root / 'success', resume=True)['state'], 'delivered')
                self.assertEqual(wf.assess(url, root / 'failure', resume=True)['state'], 'blocked')
                self.assertEqual(len(proxy.requests), count)
                if evidence_root:
                    wf.publish(root / 'observations.json', {'url': url, 'proxy_requests': proxy.requests,
                               'target_requests': target.requests, 'success': state, 'failure': failed})
                    print(f'LOOPBACK_ARTIFACTS={root}', flush=True)
        finally:
            for server in (target, proxy):
                server.shutdown()
                server.server_close()


if __name__ == '__main__':
    unittest.main()
