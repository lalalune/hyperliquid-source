import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import foundation_fde_body_2d00810 as m
def _readelf(addr,size,align):
 return ("There are 2 section headers, starting at offset 0x40:\n\nSection Headers:\n"
  "  [Nr] Name              Type             Address           Offset\n"
  "  [ 0]                   NULL             0000000000000000 000000 000000 00      0   0  0\n"
  "  [ 1] .text             PROGBITS         %016x 001000 %06x 00  AX  0   0 %d\n" % (addr,size,align))
class Span(unittest.TestCase):
 def test_misaligned(self): self.assertIsNone(m.text_section_from(_readelf(4096,16,8192)))
 def test_wrap(self): self.assertIsNone(m.text_section_from(_readelf(_U-4096,8192,4096)))
 def test_empty(self): self.assertIsNone(m.text_section_from(_readelf(8192,0,8192)))
 def test_complete(self): self.assertEqual(m.text_section_from(_readelf(8192,16,8192)),(8192,4096,16))

if __name__=='__main__': unittest.main()
