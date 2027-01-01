import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('configoptions_census_382a','research/work-items/RE-001-configoptions-default-ctor-115/census.py')
class T(unittest.TestCase):
 def run_scan(self,pos):
  import tempfile,struct as st
  data=bytearray(200)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,128,0x1000,0,16,16,0x1000)
  data[128+pos]=0xE8; st.pack_into('<i',data,128+pos+1,m.CTOR-(0x1000+pos+5))
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  return m.scan(f.name)[0][m.CTOR]
 def test_bug(self):
  self.assertEqual(self.run_scan(12),[])
 def test_ok(self):
  self.assertEqual(self.run_scan(0),[0x1000])
