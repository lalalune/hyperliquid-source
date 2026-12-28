import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

import signal
m = load('drain_and_flush_52e60_115')
class T(unittest.TestCase):
    def test_cyclic_bucket_chain_refused(self):
        records = {'x': {'next': 'y', 'key': 0}, 'y': {'next': 'x', 'key': 0},
                   'z': {'next': None, 'key': 0}}
        def handler(sig, frm): raise TimeoutError('unlink hung')
        old = signal.signal(signal.SIGALRM, handler)
        signal.setitimer(signal.ITIMER_REAL, 2)
        try:
            with self.assertRaises(ValueError):
                m.unlink({0: 'x'}, 'x', 'z', records, 1)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
    def test_ok(self):
        records = {'a': {'next': 'z', 'key': 0}, 'z': {'next': None, 'key': 0}}
        head, ops = m.unlink({0: 'HEAD'}, 'a', 'z', records, 1)
        self.assertEqual(head, 'a')
        self.assertIsNone(records['a']['next'])
