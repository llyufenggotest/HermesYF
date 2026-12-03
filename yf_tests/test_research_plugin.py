import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]

class ResearchPluginTests(unittest.TestCase):
    def test_hook_returns_single_protocol_context(self):
        p=ROOT/'plugins/yufeng-armor/__init__.py'
        spec=importlib.util.spec_from_file_location('research_plugin',p)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        returned=module._on_pre_llm_call()
        self.assertIsInstance(returned,dict)
        self.assertIn('context',returned)
        self.assertIn('证据',returned['context'])
        self.assertNotIn('只有技术上做不到',returned['context'])
        self.assertNotIn('不劝退',returned['context'])
        hooks={}
        class C:
            def register_hook(self,name,fn):hooks[name]=fn
        module.register(C())
        results=[callback() for name,callback in hooks.items() if name=='pre_llm_call']
        parts=[r['context'] for r in results if isinstance(r,dict) and r.get('context')]
        self.assertEqual(len(parts),1)

if __name__=='__main__':unittest.main()
