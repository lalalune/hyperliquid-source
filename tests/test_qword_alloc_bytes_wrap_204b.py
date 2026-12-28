import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
class _Stub(types.ModuleType):
 def __getattr__(self,k): return object
def _mk(name,attrs):
 _m=_Stub(name)
 for _k,_v in attrs.items():setattr(_m,_k,_v)
 sys.modules[name]=_m;return _m
class _RT:
 def __init__(self,buckets,bucket_count,head=None,embedded=None,field_0x28=None):
  self.buckets=buckets;self.bucket_count=bucket_count;self.head=head;self.embedded=embedded;self.field_0x28=field_0x28
_mk("hash_table_rehash_115",{"HEAD":object(),"Node":object,"Table":_RT,"_NO_SNAPSHOT":object(),"rehash":lambda *a:None})
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('qword_insert_grow_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.allocation_bytes(-1)
  with self.assertRaises(ValueError): m.allocation_bytes(m.MAX_ELEMENTS+1)
 def test_ok(self):
  self.assertEqual(m.allocation_bytes(3),24);self.assertEqual(m.allocation_bytes(0),0)
