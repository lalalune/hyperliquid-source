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
m=load('flag_clear_52cf0_115')
class T(unittest.TestCase):
 def test_bad(self):
  c=m.Chunk(0x1000,[m.Entry(i) for i in range(17)])
  with self.assertRaises(ValueError): c.entry_at(0x1000+16*0x20)
 def test_ok(self):
  c=m.Chunk(0x1000,[m.Entry(i) for i in range(16)]);self.assertEqual(c.entry_at(0x1000+15*0x20).key,15)
