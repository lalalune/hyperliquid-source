import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('composite_env_census_382a','research/work-items/RE-001-composite-env-wrapper-115/census.py')
class T(unittest.TestCase):
 def run_sites(self,nsegs):
  import tempfile
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.write(b'x'*16); f.close()
  m.BINARY=Path(f.name)
  m.exec_segments=lambda data: [(0,0x1000,16)]*nsegs
  class Fake:
   stdout=[' 1000: call 2000 <t>\n']; returncode=0
   def wait(self): return 0
  m.subprocess.Popen=lambda *a,**k: Fake()
  return m.disassembly_sites()
 def test_bug(self):
  self.assertEqual(self.run_sites(2),{0x2000:([0x1000],[],[])})
 def test_ok(self):
  self.assertEqual(self.run_sites(1),{0x2000:([0x1000],[],[])})
