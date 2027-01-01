import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('arena_snapshot_census_380a','research/work-items/RE-001-arena-snapshot-refresh-5f07200-115/census.py')
class T(unittest.TestCase):
 def run_main(self,rela_size):
  import io,contextlib,tempfile
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(64)); f.close()
  m.TEXT_OFF=0; m.TEXT_SIZE=0; m.RELA_OFF=0; m.RELA_SIZE=rela_size
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf):
   return m.main(f.name)
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'partial RELATIVE entry'):
   self.run_main(25)
 def test_ok(self):
  self.assertEqual(self.run_main(24),0)
