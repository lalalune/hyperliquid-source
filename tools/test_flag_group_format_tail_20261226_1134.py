import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flag_group_format_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_forms_skipped(self):
  base=0x1000; blob=bytearray(0x20); blob[0:2]=b"\xff\x15"
  struct.pack_into("<i",blob,2,m.SLOT_SELF-(base+6)); blob[-2:]=b"\xff\x15"; blob[-3]=0xE8
  m.sections=lambda data:[{"name":".text","address":base,"offset":0,"size":len(blob)}]
  ff15,ff25,direct,distinct,chain=m.slot_call_census(bytes(blob),[])
  self.assertEqual((ff15,ff25,direct),([base],[],[]))
if __name__=="__main__": unittest.main()
