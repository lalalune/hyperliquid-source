import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_notifier_census_380a','research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/census.py')
class T(unittest.TestCase):
 def run_main(self,mnemonic):
  import io,contextlib,tempfile,types
  from pathlib import Path
  f=tempfile.NamedTemporaryFile(delete=False); f.close()
  m.BINARY=Path(f.name)
  line=' 61bcebd:\te8 00\t'+mnemonic+' 61bca30 <x>\n'
  class Fake:
   stdout=[line]; returncode=0
   def wait(self): return 0
  m.subprocess.Popen=lambda *a,**k: Fake()
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout='')
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  return buf.getvalue()
 def test_bug(self):
  self.assertIn("direct calls: ['0x61bcebd']",self.run_main('callq'))
 def test_ok(self):
  self.assertIn("direct calls: ['0x61bcebd']",self.run_main('call'))
