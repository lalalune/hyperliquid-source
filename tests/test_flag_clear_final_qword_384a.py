import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('flag_clear_census_384a','research/work-items/RE-001-flag-clear-52cf0-115/census.py')
class T(unittest.TestCase):
 def run_main(self,off):
  import io,contextlib,tempfile,struct as st,types
  from pathlib import Path
  data=bytearray(256)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,0,0x1000,0,256,256,0x1000)
  st.pack_into('<Q',data,off,0x2000)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name); m.TARGETS=(0x2000,); m.ROUTINE_START=0x2000; m.ROUTINE_STOP=0x2010
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout='')
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn('0x10f8',self.run_main(248))
 def test_ok(self):
  self.assertIn('0x10f0',self.run_main(240))
