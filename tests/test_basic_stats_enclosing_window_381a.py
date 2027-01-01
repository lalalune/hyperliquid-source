import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('basic_stats_census_381a','research/work-items/RE-001-basic-stats-factory-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  ordered=[(0,4096),(10,200),(20,21),(30,31),(40,41),(50,51),(60,61),(70,300)]
  starts=[a for a,_ in ordered]
  self.assertEqual(m.enclosing_fde(ordered,starts,100),'0xa..0xc8')
 def test_ok(self):
  ordered=[(0,256),(16,32)]; starts=[0,16]
  self.assertEqual(m.enclosing_fde(ordered,starts,24),'0x10..0x20')
