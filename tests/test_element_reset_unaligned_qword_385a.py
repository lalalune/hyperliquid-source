import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('element_reset_census_385a','research/work-items/RE-001-element-reset-115/census.py')
class T(unittest.TestCase):
 def run_main(self,off):
  import io,contextlib,tempfile,json,struct as st
  from pathlib import Path
  data=bytearray(0x16d000); st.pack_into('<Q',data,off,0x2000)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=64; m.TEXT_VMA=0x1000; m.TARGETS=(0x2000,)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return json.loads(buf.getvalue())['0x2000']['qword_hits']
 def test_bug(self):
  self.assertEqual(self.run_main(1),[])
 def test_ok(self):
  self.assertEqual(self.run_main(8),['0x1008'])
