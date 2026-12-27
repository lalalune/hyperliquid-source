import importlib.util,sys,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n in ['artifacts','elf_index','fde_extents','foundation_millis','fee_schedule_gate_static','fee_schedule_sources_static']:
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); _m.ROOT=Path('.'); _m.sections=lambda data:[]; _m.fde_extents=lambda data:(None,[],None)
  _m.decode_export=lambda *a,**k:None; _m.require=lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None
  _m.code=lambda *a,**k:b''; _m.rel32=lambda *a,**k:0; _m.rel8=lambda *a,**k:0
  _m.SHA=''; _m.SIZE=0; _m.CALLER=(0,0); _m.FAIL=0; _m.RANGE_FAIL=0
  _m.match=lambda *a,**k:None; _m.disp=lambda *a,**k:0
  _m.canonical_manifest_path=lambda n:None; _m.manifest_path_key=lambda n:n
  sys.modules[_n]=_m
import struct,unittest
import curl_options_static as m
def _sec(off,size): return {'name':'.rela.dyn','type':4,'offset':off,'size':size,'address':0,'flags':2}
class Rela(unittest.TestCase):
 def setUp(self):
  m.load_spec=lambda:{'bindings':{},'format_objects':{},'owners':[]}
  m.fde_extents=lambda data:(None,[],None)
 def test_duplicate_section(self):
  data=struct.pack('<QQq',0x1000,8,0x2000)*2
  m.sections=lambda d:[_sec(0,24),_sec(24,24)]
  with self.assertRaisesRegex(ValueError,'one .rela.dyn'): m.analyze(data)
 def test_duplicate_slot(self):
  data=struct.pack('<QQq',0x1000,8,0x2000)+struct.pack('<QQq',0x1000,8,0x3000)
  m.sections=lambda d:[_sec(0,48)]
  with self.assertRaisesRegex(ValueError,'duplicate relocation'): m.analyze(data)
 def test_truncated(self):
  data=struct.pack('<QQq',0x1000,8,0x2000)
  m.sections=lambda d:[_sec(0,48)]
  with self.assertRaisesRegex(ValueError,'truncated'): m.analyze(data)
if __name__=="__main__": unittest.main()
