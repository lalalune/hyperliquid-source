import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('element_teardown_census_385a','research/work-items/RE-001-element-teardown-115/census.py')
class T(unittest.TestCase):
 def run_main(self,mnem):
  import io,contextlib,tempfile,types
  from pathlib import Path
  line=' 1000:\te8 fb 0f 00 00\t%s 5d516f0 <x>\n'%mnem
  class Fake:
   stdout=[line]
   returncode=0
   def wait(self): pass
  m.subprocess.Popen=lambda *a,**k: Fake()
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout='')
  f=tempfile.NamedTemporaryFile(delete=False); f.write(b''); f.close(); m.BINARY=Path(f.name)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn("direct calls: ['0x1000']",self.run_main('callq'))
 def test_ok(self):
  self.assertIn("direct calls: ['0x1000']",self.run_main('call'))
