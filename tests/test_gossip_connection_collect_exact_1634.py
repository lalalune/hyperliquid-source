import importlib.util, sys, types, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
for name,attrs in [("elf_index",dict(sections=lambda b:[])),
                   ("fde_extents",dict(eh_frame_records=lambda b,s:(None,[])))]:
 m=types.ModuleType(name)
 for k,v in attrs.items(): setattr(m,k,v)
 sys.modules[name]=m
cap=types.ModuleType("capstone"); cap.Cs=object; cap.CS_ARCH_X86=3; cap.CS_MODE_64=3; cap.__version__="0"
x86=types.ModuleType("capstone.x86"); x86.X86_OP_IMM=2; x86.X86_OP_MEM=3; x86.X86_REG_RIP=41
cap.x86=x86; sys.modules["capstone"]=cap; sys.modules["capstone.x86"]=x86
spec=importlib.util.spec_from_file_location("gossip_collect",ROOT/"research/work-items/RE-001-gossip-report-connection-count-encoding-115/collect.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
 def test_offset_exact(self):
  im=mod.Image.__new__(mod.Image); im.b=bytes(64)
  im.ss=[dict(type=1,address=0x1000,size=64,offset=0)]
  self.assertEqual(im.offset(0x1000,4),0)
  for a,n in [(0x1000,4.0),(True,4),(0x1000,True),(-1,4)]:
   with self.assertRaises(ValueError): im.offset(a,n)
 def test_native_rows_order(self):
  good=" 1000:\t90 \n 1001:\t90 \n"
  self.assertEqual(mod.native_rows(good),[(0x1000,b"\x90"),(0x1001,b"\x90")])
  with self.assertRaises(ValueError): mod.native_rows(" 1000:\t90 \n 1000:\t90 \n")
  with self.assertRaises(ValueError): mod.native_rows(" 1001:\t90 \n 1000:\t90 \n")
if __name__=="__main__": unittest.main()
