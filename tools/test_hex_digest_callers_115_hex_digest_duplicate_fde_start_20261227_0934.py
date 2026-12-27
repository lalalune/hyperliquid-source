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
import hex_digest_callers_115 as m
class DupFde(unittest.TestCase):
 def test_duplicate_start_refused(self):
  fdes=[{'start':0x1000,'end':0x1100},{'start':0x1000,'end':0x1200}]
  with self.assertRaises(ValueError): m.function_of(fdes)
  with self.assertRaises(ValueError): m._check_fdes(fdes)
 def test_distinct_starts_ok(self):
  fn=m.function_of([{'start':0x1000,'end':0x1100},{'start':0x1100,'end':0x1200}])
  self.assertEqual(fn(0x1150),0x1100)
if __name__=="__main__": unittest.main()
