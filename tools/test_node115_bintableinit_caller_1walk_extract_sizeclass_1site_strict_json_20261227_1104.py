import importlib.util,sys,types,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n in ['artifacts', 'elf_index', 'fde_extents', 'foundation_millis', 'numpy', 'capstone', 'capstone.x86_const', 'freeze_snapshot_115', 'node115_prior_corpus']:
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); _m.ROOT=Path('.'); _m.check=lambda c,m:None; _m.manifest_item=lambda *a,**k:{}
  _m.sections=lambda data:[]; _m.unwind_index=lambda data:([],[]); _m.eh_frame_records=lambda data,secs=None:([],[])
  _m.uleb=lambda *a,**k:(0,0); _m.fde_extents=lambda *a,**k:[]; _m.decode_export=lambda *a,**k:None
  sys.modules[_n]=_m
import node115_bintableinit_caller_1walk_extract_sizeclass_1site as m
class Strict(unittest.TestCase):
 def test_dup(self):
  with self.assertRaises(ValueError): m._strict_json_loads('{"a": 1, "a": 2}')
 def test_nonfinite(self):
  for bad in ('{"a": NaN}','{"a": Infinity}','{"a": -Infinity}'):
   with self.assertRaises(ValueError): m._strict_json_loads(bad)
 def test_ok(self):
  self.assertEqual(m._strict_json_loads('{"a": [1, 2.5, null]}'),{"a":[1,2.5,None]})
if __name__=="__main__": unittest.main()
