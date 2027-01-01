import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('find_family_merge_census_384a','research/work-items/RE-001-find-family-merge-115/census.py')
class T(unittest.TestCase):
 def run_main(self,site):
  import tempfile,types
  from pathlib import Path
  d=Path(tempfile.mkdtemp()); m.__file__=str(d/'census.py')
  outs=iter(['pc=1000..2000\npc=1500..1600\n',' %x:\tcall 609d0e0 <host_a>\n'%site])
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=next(outs))
  m.main()
  return (d/'callers.tsv').read_text()
 def test_bug(self):
  self.assertIn('0x1000..0x2000',self.run_main(0x1700))
 def test_ok(self):
  self.assertIn('0x1500..0x1600',self.run_main(0x1550))
