import tempfile
from pathlib import Path
import unittest
from yf_tools import task_contract as tc

class ContractHardeningTests(unittest.TestCase):
    def fixture(self,d):
        data=tc.new('example.test');data.update(scope=['example.test'],state='verify',egress='http://127.0.0.1:7890')
        f=Path(d)/'raw.txt';f.write_text('not a vulnerability proof')
        tc.add_evidence(data,str(f),'raw');tc.set_coverage(data,planned=1);tc.add_done(data,'probe',['E1'])
        return data
    def test_confirmed_needs_structured_verifier_record(self):
        with tempfile.TemporaryDirectory() as d:
            data=self.fixture(d)
            tc.add_finding(data,'f1','confirmed',evidence_ids=['E1'])
            self.assertTrue(any('verification' in p for p in tc.verify(data)))
    def test_done_reference_is_revalidated(self):
        with tempfile.TemporaryDirectory() as d:
            data=self.fixture(d);data['coverage']['done_items'][0]['evidence_ids']=['E404']
            self.assertTrue(any('E404' in p for p in tc.verify(data)))
    def test_report_deliverable_required(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(any('deliverable' in p for p in tc.verify(self.fixture(d))))
    def test_plan_ids_and_completed_ids_must_agree(self):
        with tempfile.TemporaryDirectory() as d:
            data=self.fixture(d);data['coverage']['planned_items']=[{'id':'different'}]
            self.assertTrue(any('plan' in p for p in tc.verify(data)))

if __name__=='__main__':unittest.main()
