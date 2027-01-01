import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('element_prepare_census_385a','research/work-items/RE-001-element-prepare-115/census.py')
class T(unittest.TestCase):
 def run_main(self,n):
  import io,contextlib,tempfile,json
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(n)); f.close()
  m.BINARY=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=64; m.TARGETS=(0x2000,)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return json.loads(buf.getvalue())
 def test_bug(self):
  with self.assertRaises(ValueError): self.run_main(16)
 def test_ok(self):
  self.assertIn('0x2000',self.run_main(0x16d000))
