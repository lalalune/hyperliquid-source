import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('filter_policy_dispatch_census_385a','research/work-items/RE-001-filter-policy-dispatch-115/census.py')
class T(unittest.TestCase):
 def setUp(self):
  m.TEXT_OFF=0; m.TEXT_VA=0x1000
 def test_bug(self):
  self.assertEqual(m.scan_lea_refs(b'\x48\x8d\x05\x01',[0x1100]),{0x1100:[]})
 def test_ok(self):
  import struct as st
  data=b'\x48\x8d\x05'+st.pack('<i',0xf9)
  self.assertEqual(m.scan_lea_refs(data,[0x1100]),{0x1100:[0x1000]})
