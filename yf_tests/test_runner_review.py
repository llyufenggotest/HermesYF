import json
from pathlib import Path
import tempfile
import time
import unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from yf_tools import task_contract as tc
from yf_tools.assessment_plan import ScopeViolation

class RunnerReviewTests(unittest.TestCase):
    def policy(self):
        now=datetime.now(timezone.utc)
        return {'targets':['127.0.0.1'],'exclude':[], 'allowed_tests':['http_baseline','port_scan'],
                'http_ports':[80],'http_paths':['/'],'port_scan_ports':[80],
                'requests_per_second':100,'max_targets':2,
                'window_start':(now-timedelta(seconds=1)).isoformat(),
                'window_end':(now+timedelta(seconds=30)).isoformat()}
    def contract(self,d):
        c=tc.new('127.0.0.1');c.update(state='running',scope=['127.0.0.1'],egress='http://127.0.0.1:7890')
        path=Path(d)/'contract.json';tc.save(path,c);return path
    def test_sleep_is_capped_by_real_window(self):
        from yf_tools.assessment_run import run
        p=self.policy();p['requests_per_second']=.001
        p['window_end']=(datetime.now(timezone.utc)+timedelta(seconds=.05)).isoformat()
        real_sleep=time.sleep
        def bounded_sleep(seconds):
            self.assertLess(seconds,.1,'rate sleep outlives execution window')
            real_sleep(seconds)
        with patch('yf_tools.assessment_run.time.sleep',side_effect=bounded_sleep),patch('yf_tools.assessment_run.execute_task',return_value={'status':'observed'}):
            r=run(p,['http://127.0.0.1/'])
        self.assertEqual(r['status'],'window_expired')
    def test_effective_digest_includes_contract_egress(self):
        from yf_tools.assessment_run import run,_payload_digest
        with tempfile.TemporaryDirectory() as d:
            path=self.contract(d)
            with patch('yf_tools.assessment_run.execute_task',return_value={'status':'observed'}) as action:
                r=run(self.policy(),['http://127.0.0.1/'],tasks=['http_baseline'],contract=path)
            self.assertEqual(r['policy_sha256'],_payload_digest(action.call_args.args[0]))
    def test_old_done_cannot_satisfy_failed_new_attempt(self):
        from yf_tools.assessment_run import run
        with tempfile.TemporaryDirectory() as d:
            path=self.contract(d);p=self.policy();p['allowed_tests']=['port_scan']
            with patch('yf_tools.assessment_run.execute_task',return_value={'status':'completed'}):run(p,['http://127.0.0.1/'],contract=path)
            p['port_scan_ports']=[81]
            with patch('yf_tools.assessment_run.execute_task',return_value={'status':'transport_error'}):run(p,['http://127.0.0.1/'],contract=path)
            c=tc.load(path)
            self.assertEqual(c['coverage']['planned'],2)
            self.assertEqual(c['coverage']['done'],1)
    def test_pin_blocked_by_contract_cidr_before_task(self):
        from yf_tools.assessment_run import run
        with tempfile.TemporaryDirectory() as d:
            path=self.contract(d);c=tc.load(path);c['scope']=['example.test'];c['forbidden']=['203.0.113.0/24'];tc.save(path,c)
            p=self.policy();p.update(targets=['example.test'],dns_addresses={'example.test':['203.0.113.4']})
            with patch('yf_tools.assessment_run.execute_task') as action:
                with self.assertRaises(ScopeViolation):run(p,['http://example.test/'],contract=path)
                action.assert_not_called()

if __name__=='__main__':unittest.main()
