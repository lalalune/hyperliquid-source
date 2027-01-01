import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_walk_census_382a','research/work-items/RE-001-chain-walk-51ea0-115/census.py')
class T(unittest.TestCase):
 def run_conf(self,dest):
  import types
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=' 1000:\te8 00\tcall %s <x>\n'%dest)
  return m.confirmed(0x1000,'call',0x5d51ea0)
 def test_bug(self):
  self.assertFalse(self.run_conf('15d51ea0'))
 def test_ok(self):
  self.assertTrue(self.run_conf('5d51ea0'))
