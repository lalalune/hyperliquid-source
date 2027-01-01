import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('compaction_consumer_census_383a','research/work-items/RE-001-compaction-consumer-a010-115/census.py')
class T(unittest.TestCase):
 def run_scan(self,info):
  import types
  line='0000000000001000 %s R_X86_64_RELATIVE 5efa010\n'%info
  m.subprocess.run=lambda *a,**k: types.SimpleNamespace(stdout=line)
  return m.scan_relative_relocations()
 def test_bug(self):
  self.assertEqual(self.run_scan('0000000000000008')[0x5efa010],[0x1000])
 def test_ok(self):
  self.assertEqual(self.run_scan('000000000008')[0x5efa010],[0x1000])
