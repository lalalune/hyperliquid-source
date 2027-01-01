import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_dispatch_census_381a','research/work-items/RE-001-chain-dispatch-52d70-115/census.py')
class T(unittest.TestCase):
 def run_main(self,pos):
  import io,contextlib,tempfile,types,struct as st
  from pathlib import Path
  data=bytearray(128)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,0,0x1000,0,128,128,0x1000)
  st.pack_into('<Q',data,pos,m.TARGETS[0])
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name)
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout='')
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn("stored qwords: ['0x1078']",self.run_main(120))
 def test_ok(self):
  self.assertIn("stored qwords: ['0x1070']",self.run_main(112))
