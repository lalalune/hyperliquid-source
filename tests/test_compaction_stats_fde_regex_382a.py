import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('compaction_stats_census_382a','research/work-items/RE-001-compaction-stats-header-115/census.py')
class T(unittest.TestCase):
 def run_ranges(self,line):
  import types
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=line)
  return m.fde_ranges()
 def test_bug(self):
  self.assertEqual(self.run_ranges('FDE pc=0000000010000000..0000000010001000\n'),[(0x10000000,0x10001000)])
 def test_ok(self):
  self.assertEqual(self.run_ranges('FDE pc=0000000005eedda0..0000000005eede00\n'),[(0x5eedda0,0x5eede00)])
