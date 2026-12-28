import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
from pathlib import Path
_a=types.ModuleType('artifacts'); _a.ROOT=Path('/tmp'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules['artifacts']=_a
_f=types.ModuleType('fde_extents'); _f.fde_extents=lambda d:(None,[],None)
sys.modules['fde_extents']=_f
_s=types.ModuleType('freeze_snapshot_115')
_s.RELATIVE='x'; _s.SHA256='0'*64; _s.TARGET=Path('/tmp/x')
_s.direct_calls=lambda d,t:[]; _s.fixed=lambda *a:None; _s.frame=lambda f,v:0
_s.read_va=lambda data,va,size:b'\xe8\x00\x00\x00\x00'[:size]
_s.relative_relocations=lambda d:{}; _s.rip_target=lambda *a:0
sys.modules['freeze_snapshot_115']=_s
m=load('hyperliquid_data_files_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.call_target(b'\x00'*16,(1<<64)-3)
 def test_ok(self):
  self.assertEqual(m.call_target(b'\x00'*16,0x1000),0x1005)
