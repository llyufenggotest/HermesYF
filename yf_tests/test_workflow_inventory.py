import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

class InventoryPhaseTests(unittest.TestCase):
    def test_workflow_records_numeric_inventory_before_tasks(self):
        from yf_tools.workflow import assess
        with tempfile.TemporaryDirectory() as d:
            with patch('yf_tools.workflow.run',return_value={'status':'completed','coverage_complete':False}):
                state=assess('http://127.0.0.1:8123/',d)
            inventory=Path(d)/'inventory.json'
            self.assertTrue(inventory.exists())
            data=json.loads(inventory.read_text())
            self.assertEqual(data['addresses'],['127.0.0.1'])
            self.assertEqual(data['port'],8123)
            self.assertEqual(data['discovery_scope'],'exact_target')
            self.assertEqual(state['inventory_path'],str(inventory))
    def test_template_hashes_bound_to_derived_policy(self):
        from yf_tools.workflow import make_policy
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            t=Path(d)/'control.json';t.write_text('{}')
            p=make_policy('http://127.0.0.1:8123/','http://127.0.0.1:7890',['control.json'],d)
            self.assertEqual(p['nuclei_template_hashes']['control.json'],hashlib.sha256(t.read_bytes()).hexdigest())

if __name__=='__main__':unittest.main()
