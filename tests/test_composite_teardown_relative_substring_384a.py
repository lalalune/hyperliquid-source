import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('composite_teardown_census_384a','research/work-items/RE-001-composite-teardown-5a350-115/census.py')
class T(unittest.TestCase):
 def run_main(self,addend):
  import io,contextlib,tempfile,types
  from pathlib import Path
  class Fake:
   stdout=[]
   returncode=0
   def wait(self): pass
  m.subprocess.Popen=lambda *a,**k: Fake()
  line='0000000000001000 0000000000000008 R_X86_64_RELATIVE %s\n'%addend
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=line)
  f=tempfile.NamedTemporaryFile(delete=False); f.write(b''); f.close(); m.BINARY=Path(f.name)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn('RELATIVE addends: 0',self.run_main('15d5a350'))
 def test_ok(self):
  self.assertIn('RELATIVE addends: 1',self.run_main('5d5a350'))
