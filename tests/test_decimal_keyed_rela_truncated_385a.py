import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('decimal_keyed_group_sum_census_385a','research/work-items/RE-001-decimal-keyed-group-sum-115/census.py')
class T(unittest.TestCase):
 def run_main(self,data):
  import io,contextlib,tempfile,json
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=16; m.TARGETS=(0x2000,)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return json.loads(buf.getvalue())

 def test_bug(self):
  self.assertEqual(self.run_main(bytearray(0x6be8+10))['0x2000']['rela_addends'],[])
 def test_ok(self):
  import struct as st
  data=bytearray(0x16d000); st.pack_into('<QQQ',data,0x6be8,0x1000,8,0x2000)
  self.assertEqual(self.run_main(data)['0x2000']['rela_addends'],[hex(0x6be8)])
