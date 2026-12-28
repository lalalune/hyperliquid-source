import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('node115_wide_byte_select')
F={'index_limit':32,'slot_shift':5}
V=int.from_bytes(bytes(range(1,33)),'little')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.byte_address_rule(-1,V,F)
  with self.assertRaises(ValueError): m.byte_address_rule(0,1<<256,F)
  with self.assertRaises(ValueError): m.byte_address_rule(0,V,{})
 def test_ok(self):
  self.assertEqual(m.byte_address_rule(0,V,F),32)
  self.assertEqual(m.byte_address_rule(31,V,F),1)
  self.assertEqual(m.byte_address_rule(32,V,F),0)
