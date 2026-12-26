import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flag_group_write_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_forms_skipped(self):
  base=0x1000; blob=bytearray(0x20); blob[0:2]=b"\xff\x15"
  struct.pack_into("<i",blob,2,m.SLOT_WRITE-(base+6)); blob[-2:]=b"\xff\x15"; blob[-3]=0xE8; blob[-4]=0x8b
  m.sections=lambda data:[{"name":".text","address":base,"offset":0,"size":len(blob)}]
  out=m.slot_call_census(bytes(blob),[])
  self.assertEqual(out[0],[base])
if __name__=="__main__": unittest.main()
