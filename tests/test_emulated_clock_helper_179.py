import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('emulated_clock_options_115')
class W:
 def get_current_time(self):return 7
def clock():return m.EmulatedClockOptions(W(),stored_time=100,time_elapse_only_sleep=True)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.parse_bool;m.parse_bool=lambda text:True
  try:
   with self.assertRaises(ValueError):clock().set_option("mock_sleep","false")
  finally:m.parse_bool=orig
  orig=m._div_1e6;m._div_1e6=lambda v:999
  try:
   with self.assertRaises(ValueError):clock().get_current_time()
  finally:m._div_1e6=orig
 def test_pinned_still_works(self):
  c=clock();c.set_option("mock_sleep","true");self.assertTrue(c.mock_sleep);self.assertEqual(c.get_current_time(),100)

if __name__=='__main__':unittest.main()
