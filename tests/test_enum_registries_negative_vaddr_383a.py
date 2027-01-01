import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('enum_registries_census_383a','research/work-items/RE-001-enum-registries-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  self.assertIsNone(m.read_cstr(b'abc\x00',-4))
 def test_ok(self):
  self.assertEqual(m.read_cstr(b'abc\x00',0),'abc')
