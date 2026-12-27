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
import freeze_snapshot_115 as m
class RedundantPrefix(unittest.TestCase):
 def _stores(self,hexs):
  code=bytes.fromhex(hexs)
  m.text=lambda data:(0x1000,code)
  return m.disp32_stores(b'x',0x1c58)
 def test_redundant_66_starts_at_first_prefix(self):
  self.assertEqual(self._stores('66668980581c0000'),[0x1000])
  self.assertEqual(self._stores('6666488980581c0000'),[0x1000])
  self.assertEqual(self._stores('48668980581c0000'),[0x1000])
 def test_plain_forms_unchanged(self):
  self.assertEqual(self._stores('8980581c0000'),[0x1000])
  self.assertEqual(self._stores('668980581c0000'),[0x1000])
  self.assertEqual(self._stores('488980581c0000'),[0x1000])
if __name__=="__main__": unittest.main()
