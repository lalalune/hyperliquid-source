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

m=load('hash_callee_61c3530_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("MASK64",0xFF),("P1",1),("P3",1)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.hash_callee(b"abc",0)
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.hash_callee(b"abc",0),m.hash_callee(b"abc",0))
        self.assertIsNone(m.delegate_target(100))

if __name__=='__main__': unittest.main()
