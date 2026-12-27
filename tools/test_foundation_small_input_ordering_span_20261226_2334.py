import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import foundation_small_input_ordering as m
def _elf(segs):
 data=bytearray(64+56*len(segs)+0x4000)
 data[:6]=b'\x7fELF\x02\x01'; data[6]=1
 struct.pack_into('<HHI',data,16,3,62,1); struct.pack_into('<Q',data,32,64)
 struct.pack_into('<HHH',data,52,64,56,len(segs))
 for k,(off,va,fsz,msz) in enumerate(segs):
  struct.pack_into('<IIQQQQQQ',data,64+56*k,1,5,off,va,va,fsz,msz,4096)
 return bytes(data)
class Span(unittest.TestCase):
 def test_memsz_overlap(self):
  with self.assertRaisesRegex(AssertionError,"overlap"):
   m.load_segments(_elf([(0,0x1000,0x1000,0x3000),(0x2000,0x3000,0x1000,0x1000)]))
 def test_complete(self):
  out=m.load_segments(_elf([(0,0x1000,0x1000,0x2000),(0x2000,0x3000,0x1000,0x1000)]))
  self.assertEqual(len(out),2)

if __name__=='__main__': unittest.main()
