import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('emulated_clock_options_census_384a','research/work-items/RE-001-emulated-clock-options-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.read_va(b'0123456789abcdef',[(0x1000,0,8)],0x1006,4)
 def test_ok(self):
  self.assertEqual(m.read_va(b'0123456789abcdef',[(0x1000,0,8)],0x1004,4),b'4567')
