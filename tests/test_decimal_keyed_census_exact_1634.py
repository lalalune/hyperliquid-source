import importlib.util, struct, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("decimal_census",ROOT/"research/work-items/RE-001-decimal-keyed-group-sum-115/census.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class T(unittest.TestCase):
 def test_scan_exact(self):
  text=bytes([0xE8])+struct.pack("<i",0x100)
  self.assertEqual(mod.scan_branch(text,0xE8,mod.TEXT_VMA+5+0x100),[hex(mod.TEXT_VMA)])
  for args in [(b"\x01"+bytes(4),True,1),(text,0xE8,True),(text,0xE8,float(mod.TEXT_VMA+5+0x100)),("x",0xE8,1)]:
   with self.assertRaises(ValueError): mod.scan_branch(*args)
if __name__=="__main__": unittest.main()
