
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('elf_index')
_m.sections=lambda data: []
sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents')
_m.eh_frame_records=lambda data: ({},[])
sys.modules.setdefault('fde_extents',_m)
_m=types.ModuleType('foundation_millis')
_m.decode_export=lambda *a: None
_m.require=lambda c,msg: None
sys.modules.setdefault('foundation_millis',_m)

import grow_family_panic_static as m
SECS={'.text':{'name':'.text','type':1,'flags':6,'address':0x1000,'offset':0,'size':0x20},
      '.rela.dyn':{'name':'.rela.dyn','type':4,'flags':2,'address':0x2000,'offset':0x20,'size':48}}
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaises(ValueError): m._reader(SECS,b'\x90'*0x20)(0x1010,0x20)
  with self.assertRaises(ValueError): m._relocations(SECS,b'\x00'*0x38)
 def test_complete(self):
  self.assertEqual(m._reader(SECS,b'\x90'*0x20)(0x1000,4),(0,b'\x90'*4))
  d=bytearray(0x50); struct.pack_into('<QQq',d,0x20,0x3000,8,0x4000); struct.pack_into('<QQq',d,0x38,0x3008,8,0x4008)
  self.assertEqual(m._relocations(SECS,bytes(d))[0x3008][1],0x4008)
if __name__=="__main__": unittest.main()
