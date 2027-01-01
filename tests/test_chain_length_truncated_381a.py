import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_length_census_381a','research/work-items/RE-001-chain-length-getter-115/census.py')
class T(unittest.TestCase):
 def run_main(self,size):
  import io,contextlib,tempfile
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.write(bytes(size)); f.close()
  m.BINARY=Path(f.name); m.TEXT_OFF=0; m.TEXT_SIZE=16; m.TARGETS=(0x1234,)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf):
   return m.main()
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'truncated binary'):
   self.run_main(16)
 def test_ok(self):
  self.assertEqual(self.run_main(0x16A8B0+0x1A10),0)
