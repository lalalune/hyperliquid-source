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
import struct, unittest
import fast_height_115 as m
class NodeLocation(unittest.TestCase):
 def _bind_with(self,node_loc):
  refs={va:t for va,p,l,t in m.REFERENCES}
  m.fixed=lambda *a,**k:None
  m.rip_target=lambda data,va,prefix,length:refs[va]
  def read_va(data,va,size):
   if va==m.NAME[0]: return m.NAME[1]
   if va==m.THRESHOLD: return struct.pack('<d',3.0)
   if va==m.NANOS: return struct.pack('<d',1e9)
   return bytes(size)
  m.read_va=read_va
  m.direct_calls=lambda data,t:[0x5a6c364] if t==m.TRACKED_READ else [0x4f1bace]
  m.frame=lambda fdes,va:m.WRAP_A if va==0x5a055f2 else m.WRAP_B
  m.location=lambda data,va:node_loc if va==m.LOC_NODE else ('l1/src/abci/engine.rs',262,17)
  return m.bind(b'x',[])
 def test_changed_node_location_refused(self):
  with self.assertRaises(ValueError):
   self._bind_with(('l1/src/abci/other.rs',1,1))
  with self.assertRaises(ValueError):
   self._bind_with(('l1/src/abci/node.rs',624,40))
 def test_pinned_node_location_ok(self):
  result=self._bind_with(('l1/src/abci/node.rs',623,40))
  self.assertIn('node.rs:623:40',result['tracked_read']['args'])
if __name__=="__main__": unittest.main()
