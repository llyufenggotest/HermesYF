import importlib.util
from pathlib import Path
import unittest
p=Path(__file__).resolve().parents[1]/'scripts/mcp_install_config.py'
s=importlib.util.spec_from_file_location('mcp_install_config',p)
assert s is not None and s.loader is not None
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class MCPPreservation(unittest.TestCase):
 def test_merge_preserves_proxy_filters_and_timeouts(self):
  old={'enabled':True,'env':{'HTTP_PROXY':'http://localhost:7890'},'tools':{'include':['blitz_status']},'connect_timeout':70,'command':'old','args':['old']}
  result=m.merged_config(old,{'command':'new','args':['new'],'enabled':True,'connect_timeout':30})
  self.assertEqual(result['env'],old['env']);self.assertEqual(result['tools'],old['tools']);self.assertEqual(result['connect_timeout'],70);self.assertEqual(result['command'],'new');self.assertEqual(old['command'],'old')
 def test_disabled_configuration_refused_not_enabled(self):
  with self.assertRaisesRegex(ValueError,'disabled'):m.merged_config({'enabled':False},{'enabled':True})
 def test_fresh_config(self):
  self.assertEqual(m.merged_config(None,{'enabled':True}),{'enabled':True})
