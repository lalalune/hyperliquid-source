import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('zstd_decompress_cache_115')
class T(unittest.TestCase):
    def _table(self):
        t = m.build_table(8)
        t.entries[0].obj = 'a'
        t.entries[1].obj = 'b'
        return t
    def test_bad(self):
        t = self._table(); calls = []
        def free(obj):
            calls.append(obj)
            if obj == 'b':
                raise RuntimeError('free failed')
        with self.assertRaises(RuntimeError):
            m.teardown(t, free)
        self.assertEqual(calls, ['b', 'a'])
        self.assertFalse(t.alive)
        self.assertEqual(m.teardown(t, free), [])
        self.assertEqual(calls, ['b', 'a'])
    def test_ok(self):
        t = self._table(); calls = []
        self.assertEqual(m.teardown(t, calls.append), ['b', 'a'])
        self.assertEqual(calls, ['b', 'a'])
        self.assertFalse(t.alive)
