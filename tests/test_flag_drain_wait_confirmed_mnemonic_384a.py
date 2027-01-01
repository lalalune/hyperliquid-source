import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('flag_drain_wait_census_384a','research/work-items/RE-001-flag-drain-wait-51ab0-115/census.py')
class T(unittest.TestCase):
 def run_main(self,line):
  import tempfile,struct as st,types
  data=bytearray(16); data[0]=0xe8; st.pack_into('<i',data,1,0x2000-0x1005)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BIN=f.name; m.EXEC=[(0,0x1000,16)]; m.TARGETS=[0x2000]
  m.EXPECTED={0x2000:[(0x1000,'call')]}; m.EXPECTED_RELOCS={0x2000:[]}
  m.subprocess.run=lambda cmd,*a,**k: types.SimpleNamespace(stdout=line if cmd[0]=='objdump' else '')
  try:
   m.main()
  except SystemExit as e:
   return e.code
 def test_bug(self):
  self.assertEqual(self.run_main(' 1000:\t48 8b 05\tmov 2000,%rax <call_helper>\n'),1)
 def test_ok(self):
  self.assertEqual(self.run_main(' 1000:\te8 fb 0f 00 00\tcall 2000 <x>\n'),0)
