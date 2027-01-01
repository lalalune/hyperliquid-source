import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chunked_array_census_381a','research/work-items/RE-001-chunked-array-teardown-58fb0-115/census.py')
class T(unittest.TestCase):
 def run_main(self,addr):
  import io,contextlib,tempfile,types,struct as st
  data=bytearray(64); data[16]=0xE8
  st.pack_into('<i',data,17,0x5000-0x1015)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BIN=f.name; m.EXEC=[(0,0x1000,64)]; m.TARGETS=[0x5000]
  m.EXPECTED={0x5000:[(0x1010,'call')]}; m.EXPECTED_RELOCS={0x5000:[]}
  def fake_run(cmd,*a,**k):
   if cmd[0]!='objdump': return types.SimpleNamespace(stdout='')
   return types.SimpleNamespace(stdout=' %s:\te8 00\tcall 5000 <t>\n'%addr)
  m.subprocess.run=fake_run
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): return m.main()
 def test_bug(self):
  self.assertEqual(self.run_main('11010'),1)
 def test_ok(self):
  self.assertEqual(self.run_main('1010'),0)
