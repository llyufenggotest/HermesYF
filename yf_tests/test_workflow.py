"""Target-driven workflow acceptance; network-free orchestration tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

class WorkflowTests(unittest.TestCase):
    def test_single_url_builds_policy_and_delivers_evidence(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            def fake_run(policy, targets, tasks=None, contract=None):
                from yf_tools.assessment_run import _prepare_contract_tasks, _record_contract_result
                digest='a'*64;attempt='fixture-attempt'
                _prepare_contract_tasks(contract, targets, tasks,digest,attempt)
                for task in tasks:_record_contract_result(contract, targets[0],task,{'status':'observed','task_type':task,'target':targets[0],'effective_policy_sha256':digest,'attempt_id':attempt})
                return {'status':'completed','results':[], 'task_counts':{t:1 for t in tasks},'coverage_complete':True}
            with patch('yf_tools.workflow.run', side_effect=fake_run) as action:
                r=assess('http://127.0.0.1:8123/',d,proxy='http://127.0.0.1:7890')
            self.assertEqual(r['state'],'delivered')
            self.assertTrue(Path(r['report_path']).is_file())
            p=action.call_args.args[0]
            self.assertEqual(p['http_ports'],[8123]);self.assertEqual(p['http_paths'],['/'])
            self.assertEqual(set(action.call_args.kwargs['tasks']),{'http_baseline','port_scan','template_scan'})
    def test_resume_delivered_does_not_repeat_network(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            with patch('yf_tools.workflow.run',return_value={'status':'completed','results':[],'coverage_complete':True}):
                r=assess('http://127.0.0.1:8123/',d)
            # Empty evidence cannot be delivered; a resume still cannot invent success.
            with patch('yf_tools.workflow.run') as action:
                rr=assess('http://127.0.0.1:8123/',d,resume=True)
            action.assert_not_called();self.assertNotEqual(rr['state'],'delivered')
    def test_unknown_after_crash_not_silently_retried(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            state={'kind':'yf_workflow','target':'http://127.0.0.1:8123/','state':'running','attempts':[]}
            (Path(d)/'workflow.json').write_text(json.dumps(state))
            with patch('yf_tools.workflow.run') as action:
                r=assess(state['target'],d,resume=True)
            action.assert_not_called();self.assertEqual(r['state'],'unknown')
    def test_existing_state_requires_resume(self):
        from yf_tools.workflow import assess, WorkflowError
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'workflow.json').write_text('{}')
            with self.assertRaises(WorkflowError):assess('http://127.0.0.1:8123/',d)
    def test_query_credentials_and_scheme_rejected(self):
        from yf_tools.workflow import assess, WorkflowError
        with tempfile.TemporaryDirectory() as d:
            for target in ['http://a:b@127.0.0.1/','file:///etc/passwd','http://127.0.0.1/?token=x']:
                with self.subTest(target=target),self.assertRaises(WorkflowError):assess(target,d)

if __name__=='__main__':unittest.main()
