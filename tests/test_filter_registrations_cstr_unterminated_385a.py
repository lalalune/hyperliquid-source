import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('filter_policy_registrations_census_385a','research/work-items/RE-001-filter-policy-registrations-115/census.py')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError): m.cstr(b'abc',0)
 def test_ok(self):
  self.assertEqual(m.cstr(b'abc\x00def',0),b'abc')
