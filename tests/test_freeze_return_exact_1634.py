import importlib.util, sys, types, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
cap=types.ModuleType("capstone"); cap.CS_ARCH_X86=3; cap.CS_MODE_64=3
x86=types.ModuleType("capstone.x86"); x86.X86_OP_MEM=3; x86.X86_REG_RAX=35
cap.x86=x86; cap.Cs=object; sys.modules["capstone"]=cap; sys.modules["capstone.x86"]=x86
sys.modules.setdefault("unwind_compare_115",types.SimpleNamespace(load_target=lambda:None))
spec=importlib.util.spec_from_file_location("freeze_verify",ROOT/"research/work-items/RE-012-i3927-freeze-return-115/verify.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
ADDRS=[(mod.WRITER,2248),(mod.ADAPTER,224),(mod.BLOCK,6326),(0x4f2fd70,86),(0x5b4dae0,126)]
class T(unittest.TestCase):
 def image(self,end_delta=0,body=None):
  return types.SimpleNamespace(fdes={a:{"end":a+n+end_delta} for a,n in ADDRS},
   body=body or (lambda a,n:bytes(n)))
 def test_read_exact(self):
  self.assertEqual([len(x) for x in mod.read(self.image())],[n for _,n in ADDRS])
  with self.assertRaises(ValueError): mod.read(types.SimpleNamespace(fdes={},body=lambda a,n:bytes(n)))
  im=self.image(); im.fdes[mod.WRITER]["end"]=float(mod.WRITER+2248)
  with self.assertRaises(ValueError): mod.read(im)
  with self.assertRaises(ValueError): mod.read(self.image(body=lambda a,n:"x"*n))
  with self.assertRaises(ValueError): mod.inspect("",b"",b"",b"",b"")
if __name__=="__main__": unittest.main()
