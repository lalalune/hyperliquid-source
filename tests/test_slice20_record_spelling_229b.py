import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('node115_slice20_equal')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.sequence_equal(['x'*20],['x'*20])
  with self.assertRaises(ValueError):
   m.lane_mask('x'*20,'x'*20)
  with self.assertRaises(ValueError):
   m.instruction_relation([list(range(20))],[list(range(20))])
 def test_ok(self):
  block=bytes(range(20))
  self.assertEqual(m.sequence_equal([block],[block]),1)
  self.assertEqual(m.instruction_relation([block],[bytes(20)]),0)
  self.assertEqual(m.lane_mask(block,block),0xffff)
