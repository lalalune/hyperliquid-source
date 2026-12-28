import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

import tempfile
m=load('run_tests')
class T(unittest.TestCase):
 def cmd(self,src):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'test_x.py';p.write_text(src)
   return m.test_command(['python3'],d,p)
 def test_bad(self):
  c=self.cmd('from unittest import TestCase as TC\nclass CheckX(TC):\n def test_a(self): pass\nTC=object\n')
  self.assertIn('unittest',c);self.assertNotIn('pytest',c)
 def test_ok(self):
  c=self.cmd('from unittest import TestCase\nclass CheckX(TestCase):\n def test_a(self): pass\n')
  self.assertIn('unittest',c)
  c2=self.cmd('class TestX:\n def test_a(self): pass\n')
  self.assertIn('pytest',c2)
