
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('elf_index')
_m.expected_unwind_count=lambda data: 0
_m.sections=lambda data: []
_m.unwind_index=lambda data: ([],None)
sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('reproduce')
_m.load_inventory=lambda *a: None
sys.modules.setdefault('reproduce',_m)

import fde_extents as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  secs=[{'name':'.eh_frame','type':1,'flags':2,'address':0x1000,'offset':0,'size':0x40}]
  with self.assertRaises(ValueError): m.eh_frame_records(b'\x00'*4,secs)
  sec={'name':'.text','type':1,'flags':6,'address':0x1000,'offset':0,'size':0x20}
  with self.assertRaises(ValueError): m.is_int3_fill(b'\xcc'*8,sec,0x1000,0x1020)
 def test_complete(self):
  secs=[{'name':'.eh_frame','type':1,'flags':2,'address':0x1000,'offset':0,'size':4}]
  self.assertEqual(m.eh_frame_records(b'\x00'*4,secs),({},[]))
  sec={'name':'.text','type':1,'flags':6,'address':0x1000,'offset':0,'size':0x20}
  self.assertTrue(m.is_int3_fill(b'\xcc'*0x20,sec,0x1000,0x1020))
if __name__=="__main__": unittest.main()
