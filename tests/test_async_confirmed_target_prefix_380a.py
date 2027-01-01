import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('async_value_census_380a','research/work-items/RE-001-async-value-transition-2f550-115/census.py')
class T(unittest.TestCase):
 def check(self,operand):
  import types
  line=' 1000:\te8 00\tcall '+operand+' <x>\n'
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=line)
  return m.confirmed(0x1000,'call',0x5A2F550)
 def test_bug(self):
  self.assertFalse(self.check('15a2f550'))
 def test_ok(self):
  self.assertTrue(self.check('5a2f550'))
