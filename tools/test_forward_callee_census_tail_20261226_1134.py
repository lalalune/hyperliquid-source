import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import forward_callee_index_use_static as m
class Tail(unittest.TestCase):
 def test_truncated_tail_opcode_skipped(self):
  base,target=0x1000,0x2000; blob=bytearray(0x20); blob[0]=0xE8
  struct.pack_into("<i",blob,1,target-(base+5)); blob[-1]=0xE8
  self.assertEqual(m.direct_census(bytes(blob),base,0xE8,(target,)),{target:[base]})
if __name__=="__main__": unittest.main()
