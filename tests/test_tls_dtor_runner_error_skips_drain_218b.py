import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('thread_local_dtor_registration_115')
class T(unittest.TestCase):
    def test_failing_dtor_still_drains_and_frees(self):
        reg = m.DtorRegistry()
        ran = []
        def bad(t):
            ran.append(t); raise RuntimeError('dtor failed')
        reg.register_dtor('a', lambda t: ran.append(t))
        reg.register_dtor('b', bad)
        reg.register_dtor('c', lambda t: ran.append(t))
        with self.assertRaises(RuntimeError):
            reg.run_dtors()
        self.assertEqual(ran, ['c', 'b', 'a'])
        self.assertEqual(reg.entries, [])
        self.assertEqual(reg.capacity, 0)
        self.assertTrue(reg.freed)
    def test_ok(self):
        reg = m.DtorRegistry()
        ran = []
        reg.register_dtor('a', lambda t: ran.append(t))
        reg.register_dtor('b', lambda t: ran.append(t))
        calls = reg.run_dtors()
        self.assertEqual(ran, ['b', 'a'])
        self.assertEqual(len(calls), 2)
        self.assertTrue(reg.freed)
