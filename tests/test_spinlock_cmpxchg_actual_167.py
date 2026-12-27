import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('spinlock_aggregate_total_115')
class LyingLock:
    def read(self): return 0
    def cmpxchg(self,expected,new): return (True,7)
class T(unittest.TestCase):
    def test_success_over_changed_byte_is_refused(self):
        with self.assertRaises(ValueError): m.spin_acquire(LyingLock())
    def test_ordinary_lock_still_acquires(self):
        lock=m.FakeLock(0)
        self.assertEqual(m.spin_acquire(lock),(0,0))
        self.assertEqual(lock.byte,1)

if __name__=='__main__': unittest.main()
