import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_reset_census_381a','research/work-items/RE-001-chain-reset-dispatch-4dc00-115/census.py')
class T(unittest.TestCase):
 def run_rela(self,second_off):
  import types,struct as st
  data=bytearray(0x70)
  st.pack_into('<QQq',data,0x40,0x1000,8,0x111)
  st.pack_into('<QQq',data,0x58,second_off,8,0x222)
  out='[ 9] .rela.dyn RELA 0 40\n30 0\n'
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=out)
  return m.rela_relative(bytes(data))
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate RELATIVE slot'):
   self.run_rela(0x1000)
 def test_ok(self):
  self.assertEqual(sorted(self.run_rela(0x1008)),[0x1000,0x1008])
