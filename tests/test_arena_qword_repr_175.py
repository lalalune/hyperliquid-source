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

m=load('arena_grow_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr ran")
class T(unittest.TestCase):
    def test_raising_repr_refused_cleanly(self):
        with self.assertRaises(ValueError): m.NotifyTracker(Evil())
        with self.assertRaises(ValueError): m._qword(Evil(),"head")
    def test_well_formed_still_works(self):
        t=m.NotifyTracker(0x1000,counter=3)
        self.assertEqual((t.head,t.counter),(0x1000,3))

if __name__=='__main__': unittest.main()
