import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('arena_grow_census_383a','research/work-items/RE-001-arena-grow-605d000-115/census.py')
class T(unittest.TestCase):
 def run_main(self,pos):
  import io,contextlib,tempfile,struct as st
  m.TEXT_OFF=0; m.TEXT_SIZE=100; m.RELA_OFF=0; m.RELA_SIZE=0; m.TARGETS=(0x2000,)
  data=bytearray(10); data[pos]=0xE8; st.pack_into('<i',data,pos+1,0x2000-(0x1000+pos+5))
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main(f.name)
  return buf.getvalue()
 def test_bug(self):
  self.assertIn('0x1005',self.run_main(5))
 def test_ok(self):
  self.assertIn('0x1000',self.run_main(0))
