import importlib.util, struct, sys, types, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
elf=types.ModuleType("elftools"); elffile=types.ModuleType("elftools.elf.elffile")
elffile.ELFFile=object; sys.modules["elftools"]=elf; sys.modules["elftools.elf"]=types.ModuleType("elftools.elf")
sys.modules["elftools.elf.elffile"]=elffile
for name,attrs in [("byte_progress",dict(compare=lambda *a:{})),
                   ("fde_extents",dict(fde_extents=lambda b:(None,[])))]:
 m=types.ModuleType(name)
 for k,v in attrs.items(): setattr(m,k,v)
 sys.modules[name]=m
spec=importlib.util.spec_from_file_location("kept_users_check",ROOT/"research/work-items/RE-001-i3914-kept-users-leaf/check.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
 def target(self):
  t=mod.Target.__new__(mod.Target); t.data=bytes(64); t.dyn={}
  t.segs=[(0x1000,64,0)]; return t
 def test_at_exact(self):
  t=self.target(); self.assertEqual(t.at(0x1000,4),bytes(4))
  t.segs.append((0x1000,64,0))
  with self.assertRaises(AssertionError): t.at(0x1000,4)
  t=self.target()
  for va,n in [(True,4),(0x1000,4.0),(0x1000,-1)]:
   with self.assertRaises(AssertionError): t.at(va,n)
 def test_reached_exact(self):
  t=self.target(); t.data=struct.pack("<i",0)+bytes(60)
  self.assertEqual(t.reached(0x1000,{"offset":0,"kind":2}),hex(0x1004))
  with self.assertRaises(AssertionError): t.reached(0x1000,{"offset":0,"kind":22.0})
  with self.assertRaises(AssertionError): t.reached(0x1000,{"offset":0,"kind":9})
if __name__=="__main__": unittest.main()
