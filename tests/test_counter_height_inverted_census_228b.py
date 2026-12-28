import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import sys,types
from pathlib import Path
_art=types.ModuleType('artifacts')
_art.ROOT=Path('/tmp'); _art.check=lambda *a:None
_art.manifest_item=lambda *a:{}
sys.modules['artifacts']=_art
_fde=types.ModuleType('fde_extents'); _fde.fde_extents=lambda d:(None,[],None)
sys.modules['fde_extents']=_fde
_frz=types.ModuleType('freeze_snapshot_115')
_frz.RELATIVE='x'; _frz.SHA256='0'*64; _frz.TARGET=Path('/tmp/x')
_frz.direct_calls=lambda d,t:[]; _frz.fixed=lambda *a:None
_frz.frame=lambda f,v:0; _frz.read_va=lambda d,v,n:b''
_frz.text=lambda d:(0x1000,bytes.fromhex('48894828'))
sys.modules['freeze_snapshot_115']=_frz
m=load('counter_height_invariant_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.height_stores(b'\x00'*16,0x1010,0x1000)
 def test_ok(self):
  self.assertEqual(m.height_stores(b'\x00'*16,0x1000,0x1010),[0x1000])
  self.assertEqual(m.height_stores(b'\x00'*16,0x1000,0x1000),[])
