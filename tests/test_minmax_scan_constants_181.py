import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('minmax_scan_52380_115')
nodes={0:{"next":1},1:{"next":0,"a":5,"b":9,"flag":0}}
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.MAGIC;m.MAGIC=1
  try:
   with self.assertRaises(ValueError):m.quotient(1000)
  finally:m.MAGIC=orig
  orig=m.MASK64;m.MASK64=0xFF
  try:
   with self.assertRaises(ValueError):m.scan_list(nodes,0)
  finally:m.MASK64=orig
 def test_pinned_still_works(self):
  self.assertEqual(m.quotient(1000),10);self.assertEqual(m.scan_list(nodes,0),(9,9))

if __name__=='__main__':unittest.main()
