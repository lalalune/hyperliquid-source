import importlib,importlib.util,os,sys,types
from pathlib import Path
class _TE(Exception):pass
class _Stub(types.ModuleType):
 def __getattr__(self,k):
  return 0x100000 if k.isupper() else object
for _n,_a in [("decimal_scaled_u64",{"ToolError":_TE,"Done":type("Done",(Exception,),{}),"Image":object,"Machine":object,"U64":(1<<64)-1,"INPUT":0x100000}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]})]:
 _m=_Stub(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
import signal,types as _t
_bp=_t.ModuleType('byte_progress')
_bp.compare=lambda *a:{};_bp.digest=lambda b:'';_bp.load_registry=lambda r:{'windows':[]};_bp.loads_evidence=lambda b:{}
sys.modules['byte_progress']=_bp
m=load('packet_files')
class T(unittest.TestCase):
 def test_bad(self):
  p={};p['prior_candidate']=p
  row={'id':'x1','evidence':'e','start':0,'end':8,'prior_candidate':p}
  def handler(sig,frm):raise TimeoutError('looped')
  signal.signal(signal.SIGALRM,handler);signal.setitimer(signal.ITIMER_REAL,3)
  try:
   with self.assertRaises(ValueError):m.own_records('x',{'windows':[row]})
  finally:signal.setitimer(signal.ITIMER_REAL,0)
 def test_ok(self):
  prior={'id':'x1','evidence':'e0','start':0,'end':8,'target':'t','target_body_sha256':'h'}
  row=dict(prior,evidence='e1',prior_candidate=prior)
  self.assertEqual(m.own_records('x',{'windows':[row]}),{('e1',0,8),('e0',0,8)})

if __name__=='__main__':unittest.main()
