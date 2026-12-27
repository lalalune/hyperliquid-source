import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('encrypted_fs_factory_115')
def build():return m.create_encrypted_fs(m.SharedPtr(),m.SharedPtr(),m.OutSlot())
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("GROUP_MAP",0x1234),("VTABLE_IMPL",0x1234),("OBJECT_SIZE",0x99)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):build()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  status,obj=build();self.assertEqual(status,0);self.assertEqual(obj.size,0x40);self.assertEqual(obj.groups[-1],("EncryptionProvider",0x6505300))

if __name__=='__main__':unittest.main()
