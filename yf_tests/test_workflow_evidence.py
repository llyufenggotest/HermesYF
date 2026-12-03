import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

class WorkflowEvidenceTests(unittest.TestCase):
    def test_missing_templates_are_declared_not_tested(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            with patch('yf_tools.workflow.run',return_value={'status':'completed','coverage_complete':False}):
                state=assess('http://127.0.0.1:8123/',d,templates=[])
            self.assertIn('template_scan',state['not_tested'])
    def test_supplied_policy_cannot_replace_target_host(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            with patch('yf_tools.workflow.run') as action:
                state=assess('http://127.0.0.1:8123/',d,policy={'targets':['example.test'],'allowed_tests':['http_baseline']})
            action.assert_not_called()
            self.assertEqual(state['state'],'blocked')
    def test_workflow_input_cannot_use_symlink_directory(self):
        from yf_tools.workflow import assess,WorkflowError
        with tempfile.TemporaryDirectory() as d:
            actual=Path(d)/'actual';actual.mkdir();link=Path(d)/'link';link.symlink_to(actual,target_is_directory=True)
            with self.assertRaises(WorkflowError):assess('http://127.0.0.1:8123/',link)

if __name__=='__main__':unittest.main()
