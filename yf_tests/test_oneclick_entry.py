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
    def test_fresh_clone_can_install_older_explicit_pin(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);origin=home/'origin';origin.mkdir()
            def git(*args):
                return subprocess.check_output(['git','-C',str(origin),*args],stderr=subprocess.DEVNULL,text=True).strip()
            git('init','-b','main');git('config','user.name','Test');git('config','user.email','test@example.invalid')
            (origin/'marker').write_text('one');git('add','.');git('commit','-qm','one');pin=git('rev-parse','HEAD')
            (origin/'marker').write_text('two');git('commit','-qam','two')
            b=home/'bin';b.mkdir()
            for name,body in {'id':'echo 0','apt-get':'exit 0','python3':'exit 73'}.items():
                p=b/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o700)
            env={**os.environ,'PATH':str(b)+':/usr/bin:/bin','HOME':d,'INSTALL_DIR':d+'/checkout',
                 'HERMESYF_REPO_URL':str(origin),'HERMESYF_REF':pin,'SHELL':'/bin/bash'}
            result=subprocess.run(['bash'],input=(ROOT/'deploy.sh').read_text(),env=env,capture_output=True,text=True)
            self.assertEqual(result.returncode,73,result.stdout+result.stderr)
            self.assertEqual(subprocess.check_output(['git','-C',d+'/checkout','rev-parse','HEAD'],text=True).strip(),pin)
    def test_locked_mcp_overlay_is_shipped(self):
        p=ROOT/'deploy/blitzstrike.bun.lock'
        self.assertTrue(p.is_file())
        self.assertIn('playwright-core',p.read_text())

if __name__=='__main__':unittest.main()
