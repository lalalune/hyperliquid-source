import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('node115_ring_span')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.model([8,4096,2,3],{})
  with self.assertRaises(ValueError): m.model([8,4096,2,3],{'stride':48})
  with self.assertRaises(ValueError):
   m.model([8,4096,2,3],{'sentinel':1<<63,'stride':-48,
                         'ring_tag':2,'zero_word':0})
 def test_ok(self):
  want=[2,4192,4336,4096,4096,0,4336,4096,0]
  self.assertEqual(m.model([8,4096,2,3]),want)
  self.assertEqual(m.model([8,4096,2,3],{'sentinel':1<<63,'stride':48,
                                         'ring_tag':2,'zero_word':0}),want)
