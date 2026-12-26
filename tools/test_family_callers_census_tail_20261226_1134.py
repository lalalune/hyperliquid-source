import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import family_callers_static as m
def scan(blob,base=0x1000,target=0x2000):
 secs=[{"name":".text","address":base,"offset":0,"size":len(blob)}]
 return m._raw_ref_scan(bytes(blob),secs,[target],{})
class Tail(unittest.TestCase):
 def test_lea_in_final_seven(self):
  base,target=0x1000,0x2000; blob=bytearray(0x20); off=len(blob)-7
  blob[off:off+3]=bytes([0x48,0x8d,0x05]); struct.pack_into("<i",blob,off+3,target-(base+off+7))
  self.assertEqual(scan(blob,base,target)[target]["lea"],[base+off,base+off+1])
 def test_lea32_in_final_six(self):
  base,target=0x1000,0x2000; blob=bytearray(0x20); off=len(blob)-6
  blob[off:off+2]=bytes([0x8d,0x05]); struct.pack_into("<i",blob,off+2,target-(base+off+6))
  self.assertEqual(scan(blob,base,target)[target]["lea"],[base+off])
 def test_truncated_call_byte_at_tail(self):
  blob=bytearray(0x20); blob[-1]=0xE8; blob[-2]=0xE9
  self.assertEqual(scan(blob)[0x2000]["call"],[])
if __name__=="__main__": unittest.main()
