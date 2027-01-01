import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('default_gated_predicate_getter_census_385a','research/work-items/RE-001-default-gated-predicate-getter-115/census.py')
class T(unittest.TestCase):
 def run_main(self,data):
  import io,contextlib,tempfile,json
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=16; m.TARGETS=(0x2000,)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return json.loads(buf.getvalue())

 def run_info(self,info):
  import struct as st
  data=bytearray(0x16d000); st.pack_into('<QQq',data,0x6be8,0x1000,info,0x2000)
  return self.run_main(data)['0x2000']['relative_addend_hits']
 def test_bug(self):
  self.assertEqual(self.run_info(7),[])
 def test_ok(self):
  self.assertEqual(self.run_info(8),[hex(0x6be8)])
