import importlib.util
from pathlib import Path
import os,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]

class HealthBinarySelection(unittest.TestCase):
    def test_managed_python_httpx_does_not_shadow_projectdiscovery(self):
        s=importlib.util.spec_from_file_location('health_binary',ROOT/'scripts/yf_healthcheck.py');h=importlib.util.module_from_spec(s);s.loader.exec_module(h)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'go/bin/httpx';p.parent.mkdir(parents=True);p.write_text('#!/bin/sh\n');p.chmod(0o700)
            with patch.dict(os.environ,{'HOME':d}),patch('shutil.which',return_value='/managed/venv/bin/httpx'):
                self.assertEqual(h.dependency_binary('httpx'),str(p))

if __name__=='__main__':unittest.main()
