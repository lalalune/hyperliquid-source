
import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())

import action_dispatch_shared_admission_115 as m
class Tail(unittest.TestCase):
 text={"address":0x1000,"offset":0,"size":0x10}
 def test_call_crossing_tail(self):
  data=bytearray(0x20); data[0xd]=0xe8
  struct.pack_into("<i",data,0xe,0x2000-(0x100d+5))
  with self.assertRaises(ValueError):
   m.verify_call(bytes(data),self.text,0x100d,"direct",0x2000)
 def test_marker_crossing_tail(self):
  data=bytes(0x0d)+b"\xc6abc\x0f"+bytes(0x10)
  with self.assertRaises(ValueError):
   m.verify_marker(data,self.text,0x100d,b"\xc6abc\x0f","0x0f tag")
 def test_controls(self):
  data=bytearray(0x20); data[0]=0xe8
  struct.pack_into("<i",data,1,0x2000-(0x1000+5))
  m.verify_call(bytes(data),self.text,0x1000,"direct",0x2000)
  m.verify_marker(b"\xc6abc\x0f"+bytes(0x1b),self.text,0x1000,b"\xc6abc\x0f","0x0f tag")
if __name__=="__main__": unittest.main()
