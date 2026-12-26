import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
import owned_db_open_budget_115 as m
class Tail(unittest.TestCase):
 def row(self,name,addr,off,size): return {"name":name,"type":4 if name==".rela.dyn" else 1,"flags":6,"address":addr,"offset":off,"size":size}
 def test_truncated_rela(self):
  data=struct.pack('<QQq',0x6000,8,0x1000)
  with self.assertRaisesRegex(ValueError,'truncated relocation'):
   m._relatives(data,[self.row(".rela.dyn",0x6000,0,48)])
 def test_truncated_text(self):
  with self.assertRaisesRegex(ValueError,'truncated .text'):
   m._text(b"\x90"*4,[self.row(".text",0x1000,0,16)])
 def test_controls(self):
  data=struct.pack('<QQq',0x6000,8,0x1000)
  self.assertEqual(m._relatives(data,[self.row(".rela.dyn",0x6000,0,24)]),{0x6000:0x1000})
  call=b"\xe8"+struct.pack('<i',0x2000-(0x1000+5))
  code,base=m._text(call,[self.row(".text",0x1000,0,5)])
  self.assertEqual(m._direct_calls(code,base,0x2000),[0x1000])
if __name__=="__main__": unittest.main()
