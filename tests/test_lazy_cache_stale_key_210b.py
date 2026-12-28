import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('lazy_cache_adapter_548a0_115')
def slot_with(key):
 s=m.CacheSlot(); s.key=bytearray(key); s.record=m.Record(1,b'x'*32,0); s.present=1; return s
class T(unittest.TestCase):
 def test_bad(self):
  out=m.Out('o'); ev=[]
  with self.assertRaises(ValueError):
   m.cache_ensure(out,slot_with(b'A'*25),1,b'B'*32,[0],None,ev)
  self.assertEqual(out.writes,{})
 def test_ok(self):
  out=m.Out('o'); ev=[]
  m.cache_ensure(out,slot_with(b'A'*25),1,b'A'*32,[0],None,ev)
  self.assertEqual(out.writes[0],('dword',11))
if __name__=='__main__': unittest.main()
