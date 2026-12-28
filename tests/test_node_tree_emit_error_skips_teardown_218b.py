import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('node_tree_teardown_55aa0_115')
class T(unittest.TestCase):
    def _root(self):
        return m.Node(payload='p1', next=m.Node(payload='p2'))
    def test_bad(self):
        root = self._root(); calls = []
        def emit(event):
            calls.append(event)
            if event == ('release', 'p1'):
                raise RuntimeError('release failed')
        with self.assertRaises(RuntimeError):
            m.destroy(root, emit)
        # Remaining free/release/free still emitted, in order.
        self.assertEqual([c[0] for c in calls],
                         ['release', 'free', 'release', 'free'])
        self.assertEqual(calls[2], ('release', 'p2'))
    def test_ok(self):
        calls = []
        m.destroy(self._root(), calls.append)
        self.assertEqual([c[0] for c in calls],
                         ['release', 'free', 'release', 'free'])
        self.assertEqual(calls[0], ('release', 'p1'))
