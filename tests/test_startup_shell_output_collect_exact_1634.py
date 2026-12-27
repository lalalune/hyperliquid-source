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
import json, tempfile
spec=importlib.util.spec_from_file_location("startup_collect",ROOT/"research/work-items/RE-001-startup-shell-output-115/collect.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
 def run_scope(self,pins):
  tmp=Path(tempfile.mkdtemp()); mod.PACKET=tmp
  (tmp/"scope.json").write_text(json.dumps(
   dict(target_sha256=mod.SHA,pins=pins,data_pins=[])))
  im=types.SimpleNamespace(read=lambda a,n:bytes([0x90])*n)
  return mod.obligations(im)
 def test_obligations_exact(self):
  good=[dict(name="a",va="0x1000",bytes="90")]
  self.assertEqual(self.run_scope(good)["pins"],good)
  for pins in [good+good,[dict(name="a",va="+0x1000",bytes="90")],
               [dict(name="a",va="0x1000",bytes="9 0")],
               [dict(name="a",va="0x1000",bytes="90".upper().replace("90","AB"))]]:
   with self.assertRaises(ValueError): self.run_scope(pins)
if __name__=="__main__": unittest.main()
