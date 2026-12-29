import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('mockfs_group_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.SSO_LIMIT;m.SSO_LIMIT=99
  try:
   with self.assertRaises(ValueError):m.OptionGroup("x"*16,0x90,1,1).heap_backed
  finally:m.SSO_LIMIT=orig
  orig=m.ELEMENT_SIZE;m.ELEMENT_SIZE=8
  try:
   with self.assertRaises(ValueError):m.GroupVector().register("",0x90,1,1)
  finally:m.ELEMENT_SIZE=orig
  orig=m.MOCKFS_MAP;m.MOCKFS_MAP=0x1234
  try:
   with self.assertRaises(ValueError):m.build_mockfs()
  finally:m.MOCKFS_MAP=orig
 def test_pinned_still_works(self):
  fs=m.build_mockfs();g=fs.groups.groups[0]
  self.assertEqual((g.name,g.base_offset,g.map_addr,fs.object_size),("",0x90,0x65058E0,0x98))

if __name__=='__main__':unittest.main()
