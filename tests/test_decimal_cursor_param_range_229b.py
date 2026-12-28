import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('node115_decimal_cursor')
P={'first_adjust':0xd0,'second_adjust':-0x30,'third_adjust':0xd0,
   'first_max':9,'second_max':9,'third_limit':0xa,'hundreds':100,
   'tens_scale':10,'tens_adjust':0x20,'pack_shift':16,
   'invalid_return':0x30002}
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.instruction_value(b'123',dict(P,hundreds=10000))
  with self.assertRaises(ValueError):
   m.instruction_value(b'123',dict(P,extra=1))
  with self.assertRaises(ValueError):
   m.instruction_value(b'123',dict(P,pack_shift=48))
 def test_ok(self):
  self.assertEqual(m.instruction_value(b'123',P),123<<16)
  self.assertEqual(m.instruction_value(b'12x',P),0x30002)
