import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('big_dispose_census_381a','research/work-items/RE-001-big-dispose-115/census.py')
class T(unittest.TestCase):
 def run_sites(self,lines):
  import tempfile,types,struct as st
  from pathlib import Path
  data=bytearray(128)
  st.pack_into('<Q',data,0x20,64); st.pack_into('<HH',data,0x36,56,1)
  st.pack_into('<IIQQQQQQ',data,64,1,5,0,0x1000,0,128,128,0x1000)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(data)); f.close()
  m.BINARY=Path(f.name)
  class Fake:
   stdout=lines; returncode=0
   def wait(self): return 0
  m.subprocess.Popen=lambda *a,**k: Fake()
  return m.disassembly_sites()
 def test_bug(self):
  sites=self.run_sites([' 1000: lea 0x10(%rip),%rax #\n',' 1007: lea 0x10(%rip),%rax # 2000 <x>\n'])
  self.assertEqual(sites,{0x2000:([],[],[0x1007])})
 def test_ok(self):
  sites=self.run_sites([' 1007: lea 0x10(%rip),%rax # 2000 <x>\n'])
  self.assertEqual(sites,{0x2000:([],[],[0x1007])})
