import importlib.util, sys, types
from pathlib import Path
class _Dyn(types.ModuleType):
 def __getattr__(self,k): return lambda *a,**k: None
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda *a,**k:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},
 'fde_extents':{'fde_extents':lambda data:(None,[],None)},
 'freeze_snapshot_115':{'RELATIVE':'artifacts/node/115/hl-node','SHA256':'','TARGET':Path('.'),
  'direct_calls':lambda *a,**k:[],'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'',
  'relative_relocations':lambda *a,**k:{},'rip_target':lambda *a,**k:0,
  'text':lambda data:(0,b''),'frame':lambda *a,**k:0}}
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
sys.path.insert(0,str(Path(__file__).resolve().parent))
import unittest
import hardfork_hashes_receiver_115 as m
class TruncatedRip(unittest.TestCase):
 def setUp(self):
  m.read_va=lambda data,va,size:(b'\x48\x8d\x05\x01\x00\x00\x00')[:size]
 def test_truncated_form_refused_as_value_error(self):
  with self.assertRaises(ValueError):
   m.rip_target(b'x',0x1000,b'\x48\x8d\x05',5)
 def test_complete_form_ok(self):
  self.assertEqual(m.rip_target(b'x',0x1000,b'\x48\x8d\x05',7),0x1008)
if __name__=="__main__": unittest.main()
