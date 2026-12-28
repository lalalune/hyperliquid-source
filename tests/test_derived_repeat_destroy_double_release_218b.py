import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('derived_destructor_55970_115')
class T(unittest.TestCase):
    def _obj(self):
        ref = m.Ref('r38', 2)
        return m.Obj((True, [(True, 3)], 16), ptr28=None, ptr38=ref), ref
    def test_bad(self):
        obj, ref = self._obj()
        m.complete_destroy(obj)
        first = list(obj.frees)
        m.complete_destroy(obj)  # repeat: no re-release, no re-free
        self.assertEqual(obj.frees, first)
        self.assertEqual(ref.strong, 1)
        self.assertFalse(ref.destroyed)
    def test_ok(self):
        obj, ref = self._obj()
        m.deleting_destroy(obj)
        self.assertIn(('elem', 0, 4), obj.frees)
        self.assertIn(('buffer', 16), obj.frees)
        self.assertEqual(obj.frees[-1], ('self', m.OBJECT_SIZE))
        self.assertTrue(obj.self_freed)
