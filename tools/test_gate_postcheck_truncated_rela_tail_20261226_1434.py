import importlib.util, struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Reject(Exception): pass
_STUBS={'artifacts':{'ROOT':Path('.'),'check':lambda c,m:None,'manifest_item':lambda *a,**k:{}},
 'elf_index':{'sections':lambda data:[]},
 'fde_extents':{'fde_extents':lambda data:(None,[])},
 're007_json_identifier_reader_115':{'base':None,'Reject':_Reject,'DATA_BASE':0,'OWNED_BASE':0,'IN_BASE':0,'OUT_BASE':0,'SENT':0,'ERR_CODE':0,'ERR_INV':0,'ERR_STR':0,'FIN':0,'STR_ERR':0,'WS_MASK':0},
 'bridge_event_name_codec_115':{'SHA115':'','NAMES':[],'TARGET':Path('.'),'VISITORS':[(0x2000,)]},
 'freeze_snapshot_115':{'RELATIVE':0,'SHA256':'','TARGET':Path('.'),'direct_calls':lambda *a,**k:[],'fixed':lambda *a,**k:None,'read_va':lambda *a,**k:b'','relative_relocations':lambda *a,**k:{},'rip_target':lambda *a,**k:0,'text':lambda data:(0,b''),'frame':lambda *a,**k:(0,0)}}
class _Dyn(types.ModuleType):
 def __getattr__(self,k): return type(k,(),{})
for _n,_attrs in _STUBS.items():
 if importlib.util.find_spec(_n) is None:
  _m=_Dyn(_n); [setattr(_m,k,v) for k,v in _attrs.items()]; sys.modules[_n]=_m
import gate_postcheck_static as m
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":48}]
  with self.assertRaises(ValueError):
   m.rela_entries(bytes(0x20))
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":25}]
  with self.assertRaises(ValueError):
   m.rela_entries(bytes(0x40))
 def test_complete_rela(self):
  m.sections=lambda data:[{"name":".rela.dyn","offset":0,"size":24}]
  self.assertEqual(m.rela_entries(struct.pack("<QQq",0x1000,8,0x2000)),
                   {0x1000:(8,0,0x2000)})
if __name__=="__main__": unittest.main()
