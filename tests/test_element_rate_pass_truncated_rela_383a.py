import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('element_rate_pass_census_383a','research/work-items/RE-001-element-rate-pass-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.scan_rela(b'\x00'*10,0,24,0x2000),[])
 def test_ok(self):
  import struct as st
  data=st.pack('<QQq',0x123,8,0x2000)
  self.assertEqual(m.scan_rela(data,0,24,0x2000),[0x123])
