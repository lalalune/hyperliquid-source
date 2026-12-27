
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('artifacts')
_m.ROOT=__import__('pathlib').Path('/tmp')
sys.modules.setdefault('artifacts',_m)

_sec=[{'name':'.text','type':1,'flags':6,'address':0x1000,'offset':0,'size':0x20}]
_m=types.ModuleType('elf_index')
_m.sections=lambda data: _sec
sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents')
_m.fde_extents=lambda data: None
sys.modules.setdefault('fde_extents',_m)

import gate_checkers_static as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaises(ValueError): m.read(0x1010,b'\x90'*0x20,0x20)
  with self.assertRaises(ValueError): m.read(0x1000,b'\x90'*8,0x20)
 def test_complete(self):
  self.assertEqual(m.read(0x1000,b'\x90'*0x20,4),(0,b'\x90'*4))
if __name__=="__main__": unittest.main()
