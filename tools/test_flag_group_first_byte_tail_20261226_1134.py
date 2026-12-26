import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flag_group_first_byte_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_opcode_skipped(self):
  base=0x1000; blob=bytearray(0x20); blob[0]=0xE8
  struct.pack_into("<i",blob,1,m.CALLEE-(base+5)); blob[-1]=0xE8
  m.sections=lambda data:[{"name":".text","address":base,"offset":0,"size":len(blob)}]
  self.assertEqual(m.direct_call_sites(bytes(blob)),[base])
if __name__=="__main__": unittest.main()
