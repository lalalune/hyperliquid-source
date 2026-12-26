
import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())

import cache_readback_static as m
class Tail(unittest.TestCase):
 def secs(self,blob):
  return [{"name":".text","type":1,"flags":6,"address":0x1000,"offset":0,"size":len(blob)}]
 def test_rip_tail(self):
  blob=b"\x90"*3+b"\x05"+struct.pack("<i",m.SLOT_PTR-(0x1003+5))
  sites,_=m.rip_census(blob,self.secs(blob))
  self.assertEqual(sites,[{"modrm_va":0x1003,"target":m.SLOT_PTR,"kind":"slot_ptr"}])
 def test_call_tail(self):
  blob=b"\x90"*3+b"\xe8"+struct.pack("<i",0x2000-(0x1003+5))
  self.assertEqual(m.direct_call_census(blob,self.secs(blob),0x2000),[0x1003])
 def test_controls(self):
  blob=b"\x05"+struct.pack("<i",m.SLOT_PTR-(0x1000+5))+b"\x90"
  sites,_=m.rip_census(blob,self.secs(blob)); self.assertEqual(len(sites),1)
  blob=b"\xe8"+struct.pack("<i",0x2000-(0x1000+5))+b"\x90"
  self.assertEqual(m.direct_call_census(blob,self.secs(blob),0x2000),[0x1000])
if __name__=="__main__": unittest.main()
