import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('compaction_dump_census_382a','research/work-items/RE-001-compaction-dump-66e0-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.containing_fde([(0,0x1000),(0x100,0x200)],0x180),(0x100,0x200))
 def test_ok(self):
  self.assertEqual(m.containing_fde([(0,0x100)],0x80),(0,0x100))
