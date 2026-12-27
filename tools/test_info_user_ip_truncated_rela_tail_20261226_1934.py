import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
import info_user_ip_future_115 as m
def row(va,val): return struct.pack('<QQq',va,8,val)
class Tail(unittest.TestCase):
 def run_secs(self,data,secs):
  old=m.sections; m.sections=lambda d: secs
  try: return m.relative_relocations(data)
  finally: m.sections=old
 def sec(self,size): return {"name":".rela.dyn","type":4,"flags":2,"address":0x6000,"offset":0,"size":size}
 def test_truncated_tail(self):
  data=row(0x6000,0x1000)+b"\x00"
  with self.assertRaises(ValueError): self.run_secs(data,[self.sec(len(data))])
 def test_beyond_eof(self):
  with self.assertRaises(ValueError): self.run_secs(row(0x6000,0x1000),[self.sec(48)])
 def test_duplicate_row(self):
  data=row(0x6000,0x9999)+row(0x6000,0x1000)
  with self.assertRaises(ValueError): self.run_secs(data,[self.sec(len(data))])
 def test_control(self):
  data=row(0x6000,0x1000)+row(0x6008,0x2000)
  self.assertEqual(self.run_secs(data,[self.sec(len(data))]),{0x6000:0x1000,0x6008:0x2000})
if __name__=="__main__": unittest.main()
