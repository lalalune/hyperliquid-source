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
m=load('request_rate_limiter_observer_115')
class T(unittest.TestCase):
 def test_bad(self):
  for bad in (-1,1<<64,True,2000.0):
   with self.assertRaises(ValueError): m.stride(bad)
 def test_ok(self):
  self.assertEqual(m.stride(0),1); self.assertEqual(m.stride(1999),1)
  self.assertEqual(m.stride(4000),2); self.assertEqual(m.stride(10000),5)
