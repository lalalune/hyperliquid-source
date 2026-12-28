import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('tombstone_cache_destruction_115')
class T(unittest.TestCase):
    def _cache(self, cleanables):
        c = m.Cache(entries=[(1, 1)], cleanable_head=cleanables,
                    list_head=[1], tree=object(), buffers={'b': 1})
        return c
    def test_bad(self):
        calls = []
        def boom(): calls.append('boom'); raise RuntimeError('cleanable failed')
        def good(): calls.append('good')
        c = self._cache([boom, good])
        with self.assertRaises(RuntimeError):
            m.dispose(c, False)
        self.assertEqual(calls, ['boom', 'good'])
        self.assertTrue(c.freed); self.assertEqual(c.buffers, {})
        self.assertEqual(c.list_head, []); self.assertIsNone(c.tree)
    def test_ok(self):
        calls = []
        c = self._cache([lambda: calls.append('ran')])
        trace = m.dispose(c, False)
        self.assertEqual(calls, ['ran']); self.assertTrue(c.freed)
        self.assertEqual(trace[-1], 'delete_0xe8')
