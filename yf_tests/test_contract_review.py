"""Regression checks for reviewed contract integrity boundaries (stdlib only)."""
import tempfile
import unittest
import subprocess
import sys
from pathlib import Path

from yf_tools import task_contract as tc


class ContractReviewTests(unittest.TestCase):
    def fixture(self, directory, ids=('http', 'port')):
        data = tc.new('example.test')
        data.update(scope=['example.test'], state='verify')
        artifact = Path(directory) / 'result.txt'
        artifact.write_text('baseline result', encoding='utf-8')
        tc.add_evidence(data, str(artifact), 'raw')
        data['deliverables'] = [str(artifact)]
        tc.set_coverage(data, planned=len(ids))
        data['coverage']['planned_items'] = [{'id': ident} for ident in ids]
        return data

    def test_done_and_skip_reject_cross_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory)
            tc.add_done(data, 'http', ['E1'])
            with self.assertRaises(tc.ContractError):
                tc.add_skipped(data, 'http', 'not run')
            data = self.fixture(directory)
            tc.add_skipped(data, 'port', 'not run')
            with self.assertRaises(tc.ContractError):
                tc.add_done(data, 'port', ['E1'])

    def test_verify_requires_exact_disjoint_plan_partition(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory)
            tc.add_done(data, 'http', ['E1'])
            tc.add_skipped(data, 'port', 'not run')
            self.assertEqual(tc.verify(data), [])
            for ident in ('http', 'outside'):
                with self.subTest(ident=ident):
                    data['coverage']['skipped'][0]['id'] = ident
                    self.assertTrue(any('plan' in p or 'overlap' in p for p in tc.verify(data)))

    def test_mutators_reject_unknown_plan_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory)
            with self.assertRaises(tc.ContractError):
                tc.add_done(data, 'outside', ['E1'])
            with self.assertRaises(tc.ContractError):
                tc.add_skipped(data, 'outside', 'not run')
    def test_delivered_verify_detects_tampering_and_close_cannot_reseal(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory, ('http',))
            tc.add_done(data, 'http', ['E1'])
            tc.close(data)
            self.assertEqual(data['state'], 'delivered')
            self.assertEqual(tc.verify(data), [])
            data['target'] = 'different.test'
            self.assertTrue(any('snapshot' in p for p in tc.verify(data)))
            original_hash = data['snapshot_sha256']
            tc.close(data)
            self.assertTrue(data['unmet'])
            self.assertEqual(data['snapshot_sha256'], original_hash)
            with self.assertRaises(tc.ContractError):
                tc.reopen(data)

    def test_reopened_snapshot_is_deep_copy_and_revalidated(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory, ('http',))
            tc.add_done(data, 'http', ['E1'])
            tc.close(data)
            tc.reopen(data, 'supplement')
            data['scope'].append('other.test')
            snapshot = data['delivered_snapshots'][0]
            self.assertEqual(snapshot['content']['scope'], ['example.test'])
            data['state'] = 'verify'
            self.assertEqual(tc.verify(data), [])
            snapshot['content']['scope'].append('tampered.test')
            self.assertTrue(any('snapshot' in p for p in tc.verify(data)))
    def test_transaction_saves_on_success_and_rolls_back_on_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            tc.save(path, tc.new('example.test'))
            with tc.transaction(path) as data:
                data['counter'] = 1
            self.assertEqual(tc.load(path)['counter'], 1)
            with self.assertRaises(RuntimeError):
                with tc.transaction(path) as data:
                    data['counter'] = 2
                    raise RuntimeError('abort')
            self.assertEqual(tc.load(path)['counter'], 1)

    def test_transaction_parallel_processes_keep_all_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            tc.save(path, tc.new('example.test'))
            code = ('import sys,time; from yf_tools import task_contract as tc\n'
                    'for i in range(8):\n'
                    ' with tc.transaction(sys.argv[1]) as data:\n'
                    '  value=data.get("counter",0); time.sleep(.005); data["counter"]=value+1\n')
            children = [subprocess.Popen([sys.executable, '-c', code, str(path)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        for _ in range(4)]
            for child in children:
                _, stderr = child.communicate(timeout=15)
                self.assertEqual(child.returncode, 0, stderr.decode())
            self.assertEqual(tc.load(path)['counter'], 32)

    def test_transaction_alias_uses_same_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'subdir').mkdir()
            path = root / 'contract.json'
            alias = root / 'subdir' / '..' / 'contract.json'
            tc.save(path, tc.new('example.test'))
            code = ('import sys; from yf_tools import task_contract as tc\n'
                    'print("started",flush=True)\n'
                    'with tc.transaction(sys.argv[1]) as data: data["child"]=True\n')
            with tc.transaction(path) as data:
                child = subprocess.Popen([sys.executable, '-c', code, str(alias)],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.assertEqual(child.stdout.readline().strip(), 'started')
                with self.assertRaises(subprocess.TimeoutExpired):
                    child.wait(timeout=.1)
                data['parent'] = True
            _, stderr = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, stderr)
            self.assertTrue(tc.load(path)['child'])
            self.assertTrue(tc.load(path)['parent'])

    def test_transaction_rejects_file_directory_and_lock_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'contract.json'
            tc.save(path, tc.new('example.test'))
            alias = root / 'alias.json'
            alias.symlink_to(path)
            parent_alias = root / 'alias-dir'
            parent_alias.symlink_to(root, target_is_directory=True)
            for candidate in (alias, parent_alias / path.name):
                with self.subTest(candidate=candidate), self.assertRaises(tc.ContractError):
                    with tc.transaction(candidate):
                        pass
            lock = root / (path.name + '.lock')
            lock.symlink_to(root / 'elsewhere')
            with self.assertRaises(tc.ContractError):
                with tc.transaction(path):
                    pass

    def test_cli_new_never_overwrites_existing_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            self.assertEqual(tc.main(['new', '--target', 'old.test', '-o', str(path)]), 0)
            before = path.read_bytes()
            with self.assertRaises(tc.ContractError):
                tc.main(['new', '--target', 'new.test', '-o', str(path)])
            self.assertEqual(path.read_bytes(), before)

    def test_cli_mutation_obeys_transaction_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            tc.save(path, tc.new('example.test'))
            with tc.transaction(path) as data:
                child = subprocess.Popen([sys.executable, '-m', 'yf_tools.task_contract',
                                          'set', str(path), '--egress', 'http://127.0.0.1:7890'],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                with self.assertRaises(subprocess.TimeoutExpired):
                    child.wait(timeout=.15)
                data['parent'] = True
            _, stderr = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, stderr.decode())
            self.assertTrue(tc.load(path)['parent'])
            self.assertEqual(tc.load(path)['egress'], 'http://127.0.0.1:7890')
    def attestation_fixture(self, directory, same_bytes=False):
        data = self.fixture(directory, ('http',))
        tc.add_done(data, 'http', ['E1'])
        negative = Path(directory) / 'negative.txt'
        negative.write_text('baseline result' if same_bytes else 'negative control response', encoding='utf-8')
        tc.add_evidence(data, str(negative), 'raw')
        tc.add_finding(data, 'F1', 'candidate', evidence_ids=['E1'])
        return data

    def test_old_string_verification_is_not_human_attestation(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory)
            data['findings'][0].update(status='confirmed', verification={
                'method': 'independent_reproduction', 'outcome': 'reproduced',
                'target': 'example.test', 'reproduction_evidence_id': 'E1',
                'negative_control_evidence_id': 'E2'})
            self.assertTrue(any('attestation' in p for p in tc.verify(data)))

    def test_attestation_is_explicit_human_claim_and_never_promotes_status(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory)
            tc.attest_finding(data, 'F1', reviewer='reviewer@example.test',
                              source='manual-review:ticket-42', statement='I reviewed the response pair.',
                              reproduction_evidence_id='E1', negative_control_evidence_id='E2')
            finding = data['findings'][0]
            self.assertEqual(finding['status'], 'candidate')
            record = finding['verification']
            self.assertEqual(record['method'], 'manual_attestation')
            self.assertIs(record['automatic_verification'], False)
            self.assertEqual(record['evidence_sha256'], {e['id']: e['sha256'] for e in data['evidence']})
            tc.add_finding(data, 'F1', 'confirmed', evidence_ids=['E1'])
            self.assertEqual(tc.verify(data), [])
            record['source'] = ''
            self.assertTrue(any('attestation' in p for p in tc.verify(data)))

    def test_attestation_rejects_same_bytes_and_hash_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory, same_bytes=True)
            with self.assertRaises(tc.ContractError):
                tc.attest_finding(data, 'F1', reviewer='human', source='ticket-42', statement='Reviewed',
                                  reproduction_evidence_id='E1', negative_control_evidence_id='E2')
            data = self.attestation_fixture(directory)
            tc.attest_finding(data, 'F1', reviewer='human', source='ticket-42', statement='Reviewed',
                              reproduction_evidence_id='E1', negative_control_evidence_id='E2')
            tc.add_finding(data, 'F1', 'confirmed', evidence_ids=['E1'])
            data['findings'][0]['verification']['evidence_sha256']['E1'] = '0' * 64
            self.assertTrue(any('attestation' in p for p in tc.verify(data)))

    def test_attestation_rejects_stale_evidence_and_incomplete_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory)
            for key in ('reviewer', 'source', 'statement'):
                kwargs = dict(reviewer='human', source='ticket-42', statement='Reviewed',
                              reproduction_evidence_id='E1', negative_control_evidence_id='E2')
                kwargs[key] = ''
                with self.subTest(key=key), self.assertRaises(tc.ContractError):
                    tc.attest_finding(data, 'F1', **kwargs)
            (Path(directory) / 'result.txt').write_text('changed', encoding='utf-8')
            with self.assertRaises(tc.ContractError):
                tc.attest_finding(data, 'F1', reviewer='human', source='ticket-42', statement='Reviewed',
                                  reproduction_evidence_id='E1', negative_control_evidence_id='E2')
    def test_cli_attest_records_without_confirming(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory)
            path = Path(directory) / 'contract.json'
            tc.save(path, data)
            self.assertEqual(tc.main(['attest', str(path), '--id', 'F1', '--reviewer', 'human',
                                      '--source', 'ticket-42', '--statement', 'Reviewed',
                                      '--reproduction-evidence', 'E1', '--negative-control-evidence', 'E2']), 0)
            finding = tc.load(path)['findings'][0]
            self.assertEqual(finding['status'], 'candidate')
            self.assertEqual(finding['verification']['method'], 'manual_attestation')
    def runtime_fixture(self, directory):
        data = self.fixture(directory, ('http',))
        plan = data['coverage']['planned_items'][0]
        plan.update(target='http://example.test', task_type='http_baseline',
                    policy_sha256='a' * 64, attempt_id='attempt-current')
        result = dict(target=plan['target'], task_type=plan['task_type'],
                      effective_policy_sha256=plan['policy_sha256'], attempt_id=plan['attempt_id'],
                      status='observed')
        path = Path(directory) / 'runtime.json'
        path.write_text(__import__('json').dumps(result), encoding='utf-8')
        tc.add_evidence(data, str(path), 'raw')
        tc.add_done(data, 'http', ['E2'])
        return data, result

    def test_runtime_plan_revalidates_result_attempt_policy_target_type_and_status(self):
        import json
        import copy
        with tempfile.TemporaryDirectory() as directory:
            data, result = self.runtime_fixture(directory)
            self.assertEqual(tc.verify(data), [])
            for key, value in (('attempt_id', 'attempt-old'), ('effective_policy_sha256', 'b' * 64),
                               ('target', 'http://other.test'), ('task_type', 'port_scan'),
                               ('status', 'task_error'), ('status', 'confirmed')):
                with self.subTest(key=key, value=value):
                    changed = copy.deepcopy(data)
                    path = Path(directory) / 'changed-result.json'
                    path.write_text(json.dumps(dict(result, **{key: value})), encoding='utf-8')
                    tc.add_evidence(changed, str(path), 'raw')
                    changed['coverage']['done_items'][0]['evidence_ids'] = ['E3']
                    self.assertTrue(any('runtime' in p for p in tc.verify(changed)))

    def test_runtime_plan_rejects_missing_partial_and_non_json_bindings(self):
        with tempfile.TemporaryDirectory() as directory:
            data, _ = self.runtime_fixture(directory)
            data['coverage']['done_items'][0]['evidence_ids'] = ['E1']
            self.assertTrue(any('runtime' in p for p in tc.verify(data)))
            data['coverage']['done_items'][0]['evidence_ids'] = ['E2']
            del data['coverage']['planned_items'][0]['attempt_id']
            self.assertTrue(any('runtime' in p for p in tc.verify(data)))
    def test_attestation_schema_drift_is_rejected(self):
        import copy
        with tempfile.TemporaryDirectory() as directory:
            data = self.attestation_fixture(directory)
            tc.attest_finding(data, 'F1', reviewer='human', source='ticket-42', statement='Reviewed',
                              reproduction_evidence_id='E1', negative_control_evidence_id='E2')
            tc.add_finding(data, 'F1', 'confirmed', evidence_ids=['E1'])
            for key, value in (('automatic_verification', True), ('identity_authenticated', True),
                               ('at', 'invalid'), ('at', '2026-01-01T00:00:00'),
                               ('reviewer', []), ('source', None), ('statement', ''),
                               ('target', 'other.test'), ('finding_id', 'other'),
                               ('negative_control_evidence_id', 'E404'), ('evidence_sha256', [])):
                with self.subTest(key=key, value=value):
                    changed = copy.deepcopy(data)
                    changed['findings'][0]['verification'][key] = value
                    self.assertTrue(any('attestation' in p for p in tc.verify(changed)))

    def test_plan_must_be_explicit_and_shape_errors_refuse_cleanly(self):
        import copy
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory, ('http',))
            tc.add_done(data, 'http', ['E1'])
            for field, value in (('planned_items', []), ('planned_items', None),
                                 ('planned_items', [{'id': []}]), ('done_items', ['http']),
                                 ('done_items', [{'id': [], 'evidence_ids': ['E1']}]),
                                 ('skipped', [{'id': [], 'reason': 'skip'}])):
                with self.subTest(field=field, value=value):
                    changed = copy.deepcopy(data)
                    changed['coverage'][field] = value
                    self.assertTrue(tc.verify(changed))

    def test_create_is_exclusive_and_aborted_initial_transaction_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            with self.assertRaises(RuntimeError):
                with tc.transaction(path, initial=tc.new('aborted.test')):
                    raise RuntimeError('abort')
            self.assertFalse(path.exists())
            tc.create(path, tc.new('example.test'))
            with self.assertRaises(tc.ContractError):
                tc.create(path, tc.new('other.test'))
            self.assertEqual(tc.load(path)['target'], 'example.test')
    def test_empty_runtime_spec_is_only_generic_manual_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture(directory, ('http',))
            data['coverage']['planned_items'][0].update(policy_sha256='', attempt_id='')
            tc.add_done(data, 'http', ['E1'])
            self.assertEqual(tc.verify(data), [])
            data['coverage']['planned_items'][0].update(target='example.test', task_type='http_baseline')
            self.assertTrue(any('runtime' in p for p in tc.verify(data)))
    def test_cli_can_register_explicit_plan_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'contract.json'
            tc.create(path, tc.new('example.test'))
            self.assertEqual(tc.main(['coverage', str(path), '--planned-id', 'http', '--planned-id', 'port']), 0)
            coverage = tc.load(path)['coverage']
            self.assertEqual(coverage['planned'], 2)
            self.assertEqual(coverage['planned_items'], [{'id': 'http'}, {'id': 'port'}])
            before = path.read_bytes()
            with self.assertRaises(tc.ContractError):
                tc.main(['coverage', str(path), '--planned', '1', '--planned-id', 'http', '--planned-id', 'port'])
            self.assertEqual(path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
