import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('chrootfs_group_115')
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("BASE_MAP",0x1234,m.build_chrootfs),("CHROOT_MAP",0x1234,m.build_chrootfs),("CHROOT_TYPE",3,m.chroot_dir_entry)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  v=m.build_chrootfs();self.assertEqual(v.size,2);self.assertEqual(v.groups[1].map_addr,0x6505240);self.assertEqual(m.chroot_dir_entry().option_type,9)

if __name__=='__main__':unittest.main()
