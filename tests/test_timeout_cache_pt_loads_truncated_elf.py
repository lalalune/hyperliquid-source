import struct,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import timeout_cache_object_fields_static as a
import timeout_cache_regcell_paths_static as b
class T(unittest.TestCase):
 def _elf(self,phentsize=56,phnum=1,total=128):
  data=bytearray(total)
  struct.pack_into('<Q',data,0x20,64)
  struct.pack_into('<H',data,0x36,phentsize)
  struct.pack_into('<H',data,0x38,phnum)
  if total>=120:
   struct.pack_into('<I',data,64,1)
   struct.pack_into('<QQQQ',data,72,0x1000,0x400000,0x400000,0x2000)
  return bytes(data)
 def test_bug(self):
  for m in (a,b):
   for data in (b'',b'\x7fELF'+bytes(10),self._elf(total=80),
                self._elf(phentsize=32),self._elf(phnum=4),
                'not bytes'):
    with self.assertRaises(ValueError): m.pt_loads(data)
 def test_ok(self):
  for m in (a,b):
   self.assertEqual(m.pt_loads(self._elf()),[(0x400000,0x1000,0x2000)])
   self.assertEqual(m.pt_loads(self._elf(phnum=0)),[])
if __name__=='__main__': unittest.main()
