"""Regression tests for audited task selection and evidence completion."""
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

class RunnerHardeningTests(unittest.TestCase):
    def policy(self):
        now=datetime.now(timezone.utc)
        return {'targets':['127.0.0.1'], 'exclude':[],
                'allowed_tests':['http_baseline','port_scan'],
                'http_ports':[80], 'http_paths':['/'], 'port_scan_ports':[80],
                'requests_per_second':100, 'max_targets':2,
                'window_start':(now-timedelta(minutes=1)).isoformat(),
                'window_end':(now+timedelta(minutes=1)).isoformat()}
    def test_default_executes_declared_supported_plan(self):
        from yf_tools.assessment_run import run
        with patch('yf_tools.http_baseline.inspect',return_value={'status':'observed'}), patch('yf_tools.nmap_baseline.scan',return_value={'status':'completed','ports':[]}):
            r=run(self.policy(),['http://127.0.0.1/'])
        self.assertEqual(r['task_counts'],{'http_baseline':1,'port_scan':1})
        self.assertTrue(r['coverage_complete'])
    def test_unsupported_planned_task_is_not_silently_dropped(self):
        from yf_tools.assessment_run import run
        from yf_tools.assessment_plan import PlanError
        p=self.policy();p['allowed_tests'].append('fuzz')
        with patch('yf_tools.http_baseline.inspect') as action:
            with self.assertRaisesRegex(PlanError,'unsupported'):
                run(p,['http://127.0.0.1/'])
            action.assert_not_called()
    def test_explicit_subset_reports_omissions(self):
        from yf_tools.assessment_run import run
        with patch('yf_tools.http_baseline.inspect',return_value={'status':'observed'}):
            r=run(self.policy(),['http://127.0.0.1/'],tasks=['http_baseline'])
        self.assertFalse(r['coverage_complete'])
        self.assertEqual(r['omitted_tasks'],['port_scan'])
    def test_forbidden_cidr_blocks_before_action(self):
        from yf_tools.assessment_run import run
        from yf_tools.assessment_plan import ScopeViolation
        from yf_tools import task_contract as tc
        with tempfile.TemporaryDirectory() as d:
            c=tc.new('127.0.0.1');c.update(scope=['127.0.0.0/8'],forbidden=['127.0.0.0/8'],egress='http://127.0.0.1:7890',state='running')
            p=Path(d)/'c.json';tc.save(p,c)
            with patch('yf_tools.http_baseline.inspect') as action:
                with self.assertRaises(ScopeViolation):run(self.policy(),['http://127.0.0.1/'],contract=p)
                action.assert_not_called()
    def test_contract_propagates_egress_and_registers_results(self):
        from yf_tools.assessment_run import run
        from yf_tools import task_contract as tc
        with tempfile.TemporaryDirectory() as d:
            c=tc.new('127.0.0.1');c.update(scope=['127.0.0.1'],egress='http://127.0.0.1:7890',state='running')
            path=Path(d)/'c.json';tc.save(path,c)
            with patch('yf_tools.http_baseline.inspect',return_value={'status':'observed'}) as action:
                run(self.policy(),['http://127.0.0.1/'],tasks=['http_baseline'],contract=path)
            self.assertEqual(action.call_args.args[0]['egress'],c['egress'])
            updated=tc.load(path)
            self.assertEqual(updated['coverage']['done'],1)
            self.assertEqual(len(updated['coverage']['done_items']),1)
            self.assertTrue(updated['evidence'])
    def test_last_task_past_window_not_completed(self):
        from yf_tools.assessment_run import run
        p=self.policy();p['allowed_tests']=['http_baseline']
        from yf_tools.assessment_plan import PlanError
        with patch('yf_tools.assessment_run.check_window',side_effect=[None,None,PlanError('expired')]),patch('yf_tools.http_baseline.inspect',return_value={'status':'observed'}):
            r=run(p,['http://127.0.0.1/'])
        self.assertEqual(r['status'],'window_expired')
        self.assertFalse(r['coverage_complete'])
    def test_disallowed_task_preflight(self):
        from yf_tools.assessment_run import run
        from yf_tools.assessment_plan import PlanError
        p=self.policy();p['allowed_tests']=['http_baseline']
        with patch('yf_tools.nmap_baseline.scan') as action:
            with self.assertRaises(PlanError):run(p,['127.0.0.1'],tasks=['port_scan'])
            action.assert_not_called()

if __name__=='__main__':unittest.main()
