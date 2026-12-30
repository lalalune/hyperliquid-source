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
for name,attrs in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"direct_calls":lambda *a:[],"fixed":lambda *a:None,"frame":lambda *a:0,"read_va":lambda *a:b"","relative_relocations":lambda d:{},"rip_target":lambda *a:0,"text":lambda d:(0,b"")})]:
 mod=types.ModuleType(name)
 for k,v in attrs.items():setattr(mod,k,v)
 sys.modules[name]=mod
m=load('height_advance_115')
refs={va:t for va,_,_,t in m.REFERENCES}
m.fixed=lambda *a:None;m.rip_target=lambda data,va,p,l:refs[va]
reads={m.PANIC_MSG[0]:m.PANIC_MSG[1],m.LOC[1]:m.LOC[2],m.LOC[0]+16:struct.pack("<II",10,13),m.BB_PATH[0]:m.BB_PATH[1]}
m.read_va=lambda data,va,n:reads[va][:n]
m.relative_relocations=lambda data:{m.LOC[0]:m.LOC[1]}
run=bytes.fromhex(m.ADVANCE_RUN);code=bytearray(0x700+len(run));code[:len(run)]=run;code[0x700:]=run
m.text=lambda data:(0x54838d3,bytes(code))
calls={m.BEGIN["A"]:[m.WRAPPER_CALL["A"]],m.BEGIN["B"]:[m.WRAPPER_CALL["B"]],m.BEGIN_BLOCK["A"][1]:[m.BEGIN_BLOCK["A"][0]],m.BEGIN_BLOCK["B"][1]:[m.BEGIN_BLOCK["B"][0]]}
m.direct_calls=lambda data,va:calls.get(va,[])
frames={m.WRAPPER_CALL["A"]:m.WRAPPER["A"],m.HEIGHT_READ["A"]:m.WRAPPER["A"],m.WRAPPER_CALL["B"]:m.WRAPPER["B"],m.HEIGHT_READ["B"]:m.WRAPPER["B"],m.BEGIN_BLOCK["A"][0]:m.BEGIN["A"],m.BEGIN_BLOCK["B"][0]:m.BEGIN["B"]}
m.frame=lambda fdes,va:frames[va]
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("SHA256","0"*64),("RELATIVE","elsewhere"),("PANIC",{"A":1,"B":2})]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):m.bind(b"x",[])
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(m.bind(b"x",[])["height_advance_runs"],["0x54838d3","0x5483fd3"])

if __name__=='__main__':unittest.main()
