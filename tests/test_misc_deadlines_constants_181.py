import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import struct,types
from pathlib import Path
for name,attrs in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"fixed":lambda *a:None,"read_va":lambda *a:b"","relative_relocations":lambda d:{},"rip_target":lambda *a:0})]:
 mod=types.ModuleType(name)
 for k,v in attrs.items():setattr(mod,k,v)
 sys.modules[name]=mod
m=load('misc_deadlines_115')
refs={va:t for va,_,_,t in m.REFERENCES}
m.fixed=lambda *a:None;m.rip_target=lambda data,va,p,l:refs[va]
m.relative_relocations=lambda data:dict(m.SLOTS)
m.read_va=lambda data,va,n:struct.pack("<d",600.0)
class FakeJson:
 @staticmethod
 def dumps(*a,**k):return "foreign"
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("RELATIVE","elsewhere"),("SHA256","0"*64)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.bind(b"x",[])
   finally:setattr(m,name,orig)
  orig=m.json;m.json=FakeJson
  try:
   with self.assertRaises(ValueError):m.render({"a":1})
  finally:m.json=orig
 def test_pinned_still_works(self):
  self.assertEqual(m.bind(b"x",[])["sha256"],m.SHA256)
  self.assertEqual(m.render({"a":1}),b'{\n  "a": 1\n}\n')

if __name__=='__main__':unittest.main()
