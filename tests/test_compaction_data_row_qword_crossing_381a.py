import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('compaction_data_row_census_381a','research/work-items/RE-001-compaction-data-row-115/census.py')
class T(unittest.TestCase):
 def scan(self,filesz):
  import types,struct as st
  m.TARGETS={'t':0x5000}
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout='')
  return m.scan_stored_qwords(st.pack('<Q',0x5000),[(0,0x1000,filesz)])
 def test_bug(self):
  self.assertEqual(self.scan(4),{0x5000:[]})
 def test_ok(self):
  self.assertEqual(self.scan(8),{0x5000:[(0x1000,False)]})
