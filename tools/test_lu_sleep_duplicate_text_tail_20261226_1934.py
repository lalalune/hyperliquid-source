import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
import lu_sleep_callers_115 as m
class Tail(unittest.TestCase):
 def run_secs(self,data,secs,fn):
  old=m.sections; m.sections=lambda d: secs
  try: return fn(data)
  finally: m.sections=old
 def sec(self,addr,off,size): return {"name":".text","type":1,"flags":6,"address":addr,"offset":off,"size":size}
 def test_duplicate_text(self):
  call=b"\xe8"+struct.pack('<i',0x2000-(0x1000+5))
  data=call+call
  secs=[self.sec(0x1000,0,5),self.sec(0x1005,5,5)]
  with self.assertRaises(ValueError): self.run_secs(data,secs,lambda d: m.rel32_calls(d,0x2000))
 def test_truncated_text(self):
  data=b"\x90"*4
  with self.assertRaises(ValueError): self.run_secs(data,[self.sec(0x1000,0,16)],lambda d: m.text(d))
 def test_control(self):
  call=b"\xe8"+struct.pack('<i',0x2000-(0x1000+5))
  self.assertEqual(self.run_secs(call,[self.sec(0x1000,0,5)],lambda d: m.rel32_calls(d,0x2000)),[0x1000])
if __name__=="__main__": unittest.main()
