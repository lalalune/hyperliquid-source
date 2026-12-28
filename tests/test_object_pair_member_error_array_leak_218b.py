import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('object_destructor_pair_115')
class T(unittest.TestCase):
    def test_bad(self):
        obj = m.Object(array='arr', member='mem'); events = []; calls = []
        def member_destroy(member, ev):
            calls.append(member)
            raise RuntimeError('member destroy failed')
        with self.assertRaises(RuntimeError):
            m.destroy(obj, events, member_destroy)
        self.assertTrue(obj.array_deleted)   # array not leaked
        self.assertIsNone(obj.array)
        self.assertIn(('delete_array', m.ARRAY_OFFSET), events)
        # Retry destroys nothing twice.
        m.destroy(obj, events, member_destroy)
        self.assertEqual(calls, ['mem'])
    def test_ok(self):
        obj = m.Object(array='arr', member='mem'); events = []
        m.deleting_destroy(obj, events, lambda member, ev: None)
        self.assertTrue(obj.array_deleted)
        self.assertTrue(obj.freed)
        self.assertEqual(events[-1], ('sized_delete_self', m.OBJECT_SIZE))
