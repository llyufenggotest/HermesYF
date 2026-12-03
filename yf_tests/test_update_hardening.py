"""Safe-update command behavior, no network or installation."""
from pathlib import Path
import os,subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]

class UpdateTests(unittest.TestCase):
    def test_legacy_prune_does_not_delete_user_skills(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d)/'home';skill=home/'skills/security/custom/SKILL.md';skill.parent.mkdir(parents=True);skill.write_text('private skill')
            env={**os.environ,'INSTALL_DIR':d,'HERMES_HOME':str(home)}
            p=subprocess.run(['bash',str(ROOT/'update.sh'),'--prune'],capture_output=True,text=True,env=env)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(skill.read_text(),'private skill')
    def test_update_refuses_dirty_checkout_before_fetch(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(['git','init','-q',d],check=True)
            p=Path(d);(p/'tracked').write_text('initial')
            subprocess.run(['git','-C',d,'add','.'],check=True)
            subprocess.run(['git','-C',d,'-c','user.name=fixture','-c','user.email=fixture@example.test','commit','-qm','fixture'],check=True)
            (p/'tracked').write_text('local edit')
            env={**os.environ,'INSTALL_DIR':d,'HERMESYF_REF':'a'*40}
            r=subprocess.run(['bash',str(ROOT/'update.sh')],capture_output=True,text=True,env=env)
            self.assertNotEqual(r.returncode,0)
            self.assertIn('dirty',r.stderr.lower()+r.stdout.lower())
            self.assertEqual((p/'tracked').read_text(),'local edit')

if __name__=='__main__':unittest.main()
