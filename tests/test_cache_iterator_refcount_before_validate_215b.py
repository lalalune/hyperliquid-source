import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('range_tombstone_cache_115')
class T(unittest.TestCase):
    def _shared(self):
        class Obj: pass
        ptr=Obj(); cache=Obj(); cache.bound_08=1; cache.bound_20=2; ptr.cache=cache
        return ptr,m.CountedBase()
    def test_bad(self):
        ptr,ctrl=self._shared()
        with self.assertRaises(KeyError):
            m.iterator_from_cache((ptr,ctrl),{},0,None,0)
        self.assertEqual(ctrl.use,1)
    def test_ok(self):
        ptr,ctrl=self._shared()
        it=m.iterator_from_cache((ptr,ctrl),{'plus8':7},0,None,0)
        self.assertEqual(it['field_28'],7); self.assertEqual(ctrl.use,2)
