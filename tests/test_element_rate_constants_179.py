import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('element_rate_pass_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.MASK64;m.MASK64=0xFF
  try:
   with self.assertRaises(ValueError):m.compute_rate(0x100,0,10,2)
  finally:m.MASK64=orig
 def test_pinned_still_works(self):self.assertEqual(m.compute_rate(100,0,10,2),50)

if __name__=='__main__':unittest.main()
