import importlib.util, sys, types, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
cap=types.ModuleType("capstone"); cap.CS_ARCH_X86=3; cap.CS_MODE_64=3
cap.x86=types.SimpleNamespace(X86_OP_REG=1,X86_OP_MEM=2,X86_REG_RIP=41,X86_REG_RSP=44)
class Cs:
 def __init__(self,*a): self.detail=False
 def disasm(self,body,start): return iter([])
cap.Cs=Cs; sys.modules["capstone"]=cap
sys.modules.setdefault("unwind_compare_115",types.SimpleNamespace(SHA256="0"*64,load_target=lambda:None))
spec=importlib.util.spec_from_file_location("spot_owner_check",ROOT/"research/work-items/RE-004-i3913-spot-owner-115/check.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
 def test_decode_exact(self):
  im=types.SimpleNamespace(fdes={0x1000:{"end":0x1000}},body=lambda a,n:b"")
  self.assertEqual(mod.decode(im,0x1000,0),{})
  for a,n in [(0x1000,0.0),(True,0),(0x2000,0),(0x1000,-1)]:
   with self.assertRaises(ValueError): mod.decode(im,a,n)
 def test_text_no_wrap(self):
  im=types.SimpleNamespace(data=b"abcd",_offset=lambda s,a:-2)
  with self.assertRaises(ValueError): mod.text(im,0,b"cd")
  im2=types.SimpleNamespace(data=b"abcd",_offset=lambda s,a:1)
  mod.text(im2,0,b"bc")
  with self.assertRaises(ValueError): mod.text(im2,0,b"")
if __name__=="__main__": unittest.main()
