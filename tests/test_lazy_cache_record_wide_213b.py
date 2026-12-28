import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('lazy_cache_adapter_548a0_115')
class T(unittest.TestCase):
 def test_bad(self):
  slot=m.CacheSlot(); slot.record=1<<64; out=m.Out('o')
  with self.assertRaises(ValueError): m.cache_ensure(out,slot,1,bytes(32),[7],None,[])
  self.assertEqual(out.writes,{})
  slot=m.CacheSlot(); y=[1<<64]
  with self.assertRaises(ValueError): m.cache_ensure(m.Out('o'),slot,1,bytes(32),y,None,[])
  self.assertIsNone(slot.record); self.assertEqual(slot.present,0)
 def test_ok(self):
  slot=m.CacheSlot(); y=[7]; out=m.Out('o')
  m.cache_ensure(out,slot,1,bytes(32),y,None,[])
  self.assertEqual(slot.present,1); self.assertEqual(slot.record.moved,7); self.assertEqual(y,[0])
  out2=m.Out('o2'); m.cache_ensure(out2,slot,1,bytes(32),[9],None,[])
  self.assertEqual(out2.writes[0],('dword',11))
if __name__=='__main__': unittest.main()
