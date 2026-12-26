
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('artifacts')
_m.ROOT=__import__('pathlib').Path('/tmp')
sys.modules.setdefault('artifacts',_m)
_m=types.ModuleType('elf_index')
_m.sections=lambda data: []
sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents')
_m.fde_extents=lambda data: None
sys.modules.setdefault('fde_extents',_m)

import error_vtable as m
def elf(rela_size=48,total=400):
 d=bytearray(total); d[:6]=b'\x7fELF\x02\x01'
 struct.pack_into('<Q',d,40,64); struct.pack_into('<HH',d,58,64,4)
 def sh(i,typ,off,size,link=0,entsize=0):
  struct.pack_into('<IIQQQQIIQQ',d,64+i*64,0,typ,0,0,off,size,link,0,0,entsize)
 sh(1,4,320,rela_size,2,24); sh(2,11,368,24,3,24); sh(3,3,392,8)
 struct.pack_into('<QQq',d,320,0x1000,8,0x2000)
 if total>=368: struct.pack_into('<QQq',d,344,0x1008,8,0x2008)
 return bytes(d)
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaises(ValueError): m.relocations(elf(total=344))
  with self.assertRaises(ValueError): m.relocations(elf()[:100])
 def test_complete(self):
  r=m.relocations(elf()); self.assertEqual(r['counts']['total'],2)
  self.assertEqual(r['map'][0x1008]['addend'],0x2008)
if __name__=="__main__": unittest.main()
