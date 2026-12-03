"""The streamed bootstrap must work without manual version variables."""
from pathlib import Path
import os,subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
class BootstrapEntryTests(unittest.TestCase):
    def test_clean_environment_reaches_automatic_bootstrap(self):
        # Deliberately stop at apt; no package, checkout or profile is changed.
        with tempfile.TemporaryDirectory() as d:
            b=Path(d)/'bin';b.mkdir(); log=Path(d)/'called'
            for name,body in {'id':'echo 0','apt-get':'printf "apt-called\\n" >> "$BOOT_LOG"; exit 73'}.items():
                p=b/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o700)
            env={'PATH':str(b)+':/usr/bin:/bin','HOME':d,'INSTALL_DIR':d+'/checkout','BOOT_LOG':str(log),'SHELL':'/bin/bash'}
            p=subprocess.run(['bash',str(ROOT/'deploy.sh')],env=env,capture_output=True,text=True)
            self.assertTrue(log.is_file(),p.stdout+p.stderr)
            self.assertEqual(p.returncode,73,p.stdout+p.stderr)
            self.assertNotIn('Set HERMESYF_REF',p.stderr)
    def test_locked_mcp_overlay_is_shipped(self):
        p=ROOT/'deploy/blitzstrike.bun.lock'
        self.assertTrue(p.is_file())
        self.assertIn('playwright-core',p.read_text())

if __name__=='__main__':unittest.main()
