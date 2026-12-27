import importlib,importlib.util,os,sys,types
from pathlib import Path
for _n,_a in [("artifacts",{"ROOT":Path("/tmp"),"check":lambda *a:None,"manifest_item":lambda *a:{}}),("fde_extents",{"eh_frame_records":lambda d,s:({},{}) ,"fde_extents":lambda d:(None,[],None)}),("freeze_snapshot_115",{"RELATIVE":"artifacts/node/115/hl-node","SHA256":"0"*64,"TARGET":Path("/tmp"),"read_va":lambda *a:b"","relative_relocations":lambda d:{},"direct_calls":lambda *a:[],"fixed":lambda *a:None,"frame":lambda *a:None,"rip_target":lambda *a:0,"text":lambda *a:b""}),("elf_index",{"sections":lambda d:[],"unwind_index":lambda *a:[]}),("decimal_scaled_u64",{}),("capstone",{})]:
 _m=types.ModuleType(_n)
 for _k,_v in _a.items():setattr(_m,_k,_v)
 sys.modules[_n]=_m
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
def dag(n=17):
 v=1
 for _ in range(n):v=[v,v]
 return v

import types as _t
_bp=_t.ModuleType('byte_progress')
_bp.compare=lambda *a:None; _bp.digest=lambda b:''
_bp.load_registry=lambda *a:{'windows':[]}
_bp.loads_evidence=lambda raw:{'rows':[{'id':'r1','nested':{'x':1}}]}
sys.modules['byte_progress']=_bp
m=load('packet_files')
class T(unittest.TestCase):
 def test_records_not_aliased_to_cache(self):
  m._cache.clear(); m._cache[('p','json')]={'rows':[{'id':'r1','nested':{'x':1}}]}
  first=m._records('p'); first['rows'][0]['nested']['x']=99; first['rows'].append({'id':'evil'})
  second=m._records('p')
  self.assertEqual(second,{'rows':[{'id':'r1','nested':{'x':1}}]})
 def test_replaced_not_aliased_to_caller(self):
  prior={'id':'a','target':'t','start':0,'end':1,'target_body_sha256':'h','nested':{'x':1}}
  row={'id':'b','prior_candidate':prior}
  out=m.replaced(row); out['nested']['x']=99; out['id']='evil'
  self.assertEqual(prior['id'],'a'); self.assertEqual(prior['nested']['x'],1)
if __name__=='__main__': unittest.main()
