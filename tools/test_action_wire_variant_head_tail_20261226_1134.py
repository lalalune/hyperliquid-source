import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import action_wire_variant_methods_115 as m
class Tail(unittest.TestCase):
 def test_slot_call_in_final_six_of_head(self):
  target,slot,method=0x1000,0x3000,0x4000; head=bytearray(64); off=len(head)-6
  head[off:off+2]=b"\xff\x15"; struct.pack_into("<i",head,off+2,slot-(target+off+6))
  self.assertEqual(m.find_indirect_call(bytes(head),target,{slot:method}),(target+off,slot,method))
 def test_earlier_slot_call_still_found(self):
  target,slot,method=0x1000,0x3000,0x4000; head=bytearray(64)
  head[0:2]=b"\xff\x15"; struct.pack_into("<i",head,2,slot-(target+6))
  self.assertEqual(m.find_indirect_call(bytes(head),target,{slot:method}),(target,slot,method))
if __name__=="__main__": unittest.main()
