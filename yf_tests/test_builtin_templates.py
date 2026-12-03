import hashlib,json
from pathlib import Path
import tempfile
import unittest

class BuiltinTemplateTests(unittest.TestCase):
    def test_default_plan_includes_reviewed_detection_templates(self):
        from yf_tools.workflow import make_policy
        p=make_policy('http://127.0.0.1:8123/','http://127.0.0.1:7890')
        self.assertIn('template_scan',p['allowed_tests'])
        self.assertGreaterEqual(len(p['nuclei_templates']),2)
        root=Path(p['approved_template_dir'])
        for name in p['nuclei_templates']:
            raw=(root/name).read_bytes()
            self.assertEqual(p['nuclei_template_hashes'][name],hashlib.sha256(raw).hexdigest())
            t=json.loads(raw)
            self.assertIn('http',t)
            for b in t['http']:
                self.assertIn(b['method'],['GET','HEAD'])
                for path in b['path']:self.assertIn(path[len('{{BaseURL}}'):],p['http_paths'])

if __name__=='__main__':unittest.main()
