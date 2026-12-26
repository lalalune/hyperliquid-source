
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
class _Dyn(types.ModuleType):
 def __getattr__(self,k): return type(k,(),{})
_mat=_Dyn('re16_state_materialize115')
_mat.BINARY='x'; _mat.SHA256='x'; _mat.M64=(1<<64)-1; _mat.ENTRY_SP=0x100000; _mat.SAVED_REGS=[]; _mat.SAVED={}; _mat.STACK_TOP=0x200000
class _E(Exception): pass
_mat.ToolError=_E; _mat.Boundary=_E; _mat.fail=lambda m:(_ for _ in ()).throw(ValueError(m)); _mat.decode=lambda c,v:None
sys.modules.setdefault('re16_state_materialize115',_mat)

import re16_state_writer115 as m
class Img: pass
class Tail(unittest.TestCase):
 def img(self,data,size):
  im=Img(); im.data=data; im.text={"address":0x1000,"offset":0,"size":size}; return im
 def test_truncated(self):
  body=bytearray(0x20); body[0x10:0x12]=b"\xff\x15"; struct.pack_into("<i",body,0x12,0x100)
  with self.assertRaises(ValueError): m.slot_users(self.img(bytes(body[:0x14]),0x20),0x1000+0x10+6+0x100)
 def test_complete(self):
  body=bytearray(0x20); i=len(body)-8; body[i:i+2]=b"\xff\x15"; struct.pack_into("<i",body,i+2,0x100)
  self.assertEqual(m.slot_users(self.img(bytes(body),len(body)),0x1000+i+6+0x100),[0x1000+i])
if __name__=="__main__": unittest.main()
