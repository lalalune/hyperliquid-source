import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('arena_allocate_census_380a','research/work-items/RE-001-arena-allocate-605d930-115/census.py')
class T(unittest.TestCase):
 def run_main(self,pos):
  import io,contextlib,tempfile,struct as st
  data=bytearray(64); data[pos]=0xE8
  st.pack_into('<i',data,pos+1,0x605D930-(pos+0x1000+5))
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.TEXT_OFF=0; m.TEXT_SIZE=16; m.RELA_OFF=0; m.RELA_SIZE=0
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main(f.name)
  return buf.getvalue()
 def test_bug(self):
  self.assertIn('direct calls: 0x100b',self.run_main(11))
 def test_ok(self):
  self.assertIn('direct calls: 0x100a',self.run_main(10))
