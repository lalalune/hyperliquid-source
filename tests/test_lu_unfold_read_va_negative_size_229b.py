import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
from pathlib import Path
_a=types.ModuleType('artifacts'); _a.ROOT=Path('/tmp'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules['artifacts']=_a
_e=types.ModuleType('elf_index'); _e.sections=lambda d:[{'type':1,'address':0x1000,'size':0x100,'offset':0}]; _e.unwind_index=lambda d:[]
sys.modules['elf_index']=_e
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None); _f.eh_frame_records=lambda d,*a:(None,[])
sys.modules['fde_extents']=_f
m=load('lu_unfold_state_115')
DATA=bytes(range(256))
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.read_va(DATA,0x1000,-1)
  with self.assertRaises(ValueError): m.read_va(DATA,-8,4)
 def test_ok(self):
  self.assertEqual(m.read_va(DATA,0x1000,4),bytes([0,1,2,3]))
  self.assertEqual(m.read_va(DATA,0x10fc,4),bytes([252,253,254,255]))
