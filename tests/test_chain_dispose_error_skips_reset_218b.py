import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('chain_reset_dispatch_4dc00_115')
class T(unittest.TestCase):
    def _run(self, dispose):
        def node(nxt, arg):
            return m.ChainNode(nxt, arg, m.ChainString(111, 3, False),
                               m.ChainString(222, 2, False))
        fs = m.FourthStruct(node(node(None, 'b'), 'a'))
        try:
            result = m.run(0x1000, object(), 7, fs, lambda v: None,
                           dispose, lambda o: m.ProduceResult(1),
                           lambda a: None, lambda *a: 0, lambda a: None)
        except RuntimeError:
            return fs, None
        return fs, result
    def test_bad(self):
        calls = []
        def dispose(arg):
            calls.append(arg)
            if arg == 'a':
                raise RuntimeError('dispose failed')
        fs, result = self._run(dispose)
        self.assertIsNone(result)
        self.assertEqual(calls, ['a', 'b'])  # later node still disposed
        self.assertIsNone(fs.head)           # struct still reset
        self.assertEqual((fs.field10, fs.field18, fs.field20, fs.field28),
                         (0, m.INLINE, m.INLINE, 0))
    def test_ok(self):
        calls = []
        fs, result = self._run(calls.append)
        self.assertEqual(calls, ['a', 'b'])
        self.assertEqual(result[0], 0)
        self.assertIsNone(fs.head)
