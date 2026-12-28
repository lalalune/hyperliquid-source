import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('node115_checked_read32')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.validate_caller(m.EXPECTED_CALLERS[0],b'')
  with self.assertRaises(ValueError):
   m.direct_target(0x1000,[0xe8,0,0,0,0])
  with self.assertRaises(ValueError):
   m.direct_target(True,b'\xe8\x00\x00\x00\x00')
 def test_ok(self):
  self.assertEqual(m.direct_target(0x1000,b'\xe8\xfb\xff\xff\xff'),0x1000)
