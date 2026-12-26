
import sys, types, unittest, struct
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
_m=types.ModuleType('artifacts')
_m.load_manifest=lambda *a: None
sys.modules.setdefault('artifacts',_m)
_m=types.ModuleType('elf_index')
_m.sections=lambda data: []
sys.modules.setdefault('elf_index',_m)

import build_provenance as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  sec={'name':'.dynstr','type':3,'offset':0,'size':0x40}
  with self.assertRaises(ValueError): m.section_bytes(b'abc\x00',sec)
 def test_complete(self):
  sec={'name':'.dynstr','type':3,'offset':0,'size':4}
  self.assertEqual(m.section_bytes(b'abc\x00',sec),b'abc\x00')
if __name__=="__main__": unittest.main()
