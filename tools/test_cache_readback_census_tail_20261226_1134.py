import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cache_readback_static as m
def secs(n,base=0x1000): return [{"name":".text","flags":4,"type":1,"offset":0,"size":n,"address":base}]
class Tail(unittest.TestCase):
 def test_rip_modrm_in_final_five(self):
  base=0x1000; blob=bytearray(0x20); off=len(blob)-5; blob[off]=0x05
  struct.pack_into("<i",blob,off+1,m.SLOT_PTR-(base+off+5))
  sites,_=m.rip_census(bytes(blob),secs(len(blob),base))
  self.assertEqual([s["modrm_va"] for s in sites],[base+off])
 def test_call_in_final_five(self):
  base,callee=0x1000,0x2000; blob=bytearray(0x20); off=len(blob)-5; blob[off]=0xE8
  struct.pack_into("<i",blob,off+1,callee-(base+off+5))
  self.assertEqual(m.direct_call_census(bytes(blob),secs(len(blob),base),callee),[base+off])
if __name__=="__main__": unittest.main()
