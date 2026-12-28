import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
for _n,_a in [('elf_index',{'sections':lambda d:[]}),
              ('fde_extents',{'eh_frame_records':lambda d,s:(None,[])})]:
 _mod=types.ModuleType(_n)
 for _k,_v in _a.items(): setattr(_mod,_k,_v)
 sys.modules[_n]=_mod
m=load('decimal96')
PARAMS=(0xCCCCCCCC,0x199999999999999A,0xCCCCCCCCCCCCCCCD)
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.limb_relation(0,0,(1<<32)-1,1<<16,((1<<32)-1,(1<<64)-1,(1<<64)-1))
 def test_ok(self):
  self.assertEqual(m.limb_relation(1000,0,0,1<<16,PARAMS),
                   m.string_spec(1000,0,0,1<<16))
