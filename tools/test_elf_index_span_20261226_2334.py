import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
_rep=types.ModuleType('reproduce'); _rep.load_inventory=lambda p:{}
sys.modules.setdefault('reproduce',_rep)
import elf_index as m
def _elf(addr,align,size=16):
 names=b'\x00.text\x00.shstrtab\x00'; shoff=(64+len(names)+7)&~7
 data=bytearray(shoff+3*64); data[:6]=b'\x7fELF\x02\x01'; data[6]=1
 struct.pack_into('<Q',data,40,shoff); struct.pack_into('<HHH',data,58,64,3,2)
 data[64:64+len(names)]=names
 struct.pack_into('<IIQQQQIIQQ',data,shoff+64,1,1,6,addr,64,size,0,0,align,0)
 struct.pack_into('<IIQQQQIIQQ',data,shoff+128,7,3,0,0,64,len(names),0,0,1,0)
 return bytes(data)
class Span(unittest.TestCase):
 def test_misaligned(self):
  with self.assertRaisesRegex(ValueError,"sh_addralign"): m.sections(_elf(4096,8192))
 def test_non_power_of_two(self):
  with self.assertRaisesRegex(ValueError,"power of two"): m.sections(_elf(4096,3))
 def test_complete(self):
  self.assertEqual([s['name'] for s in m.sections(_elf(8192,8192))],['','.text','.shstrtab'])

if __name__=='__main__': unittest.main()
