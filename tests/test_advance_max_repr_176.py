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

m=load('advance_max_raise_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr ran")
class T(unittest.TestCase):
    def test_raising_repr_refused_cleanly(self):
        with self.assertRaises(ValueError): m.advance_past({0xD8:0},Evil())
        with self.assertRaises(ValueError): m.max_store({0xE0:0},Evil())
    def test_pinned_still_works(self):
        obj={0xD8:5,0xE0:5}; m.advance_past(obj,5); m.max_store(obj,9)
        self.assertEqual(obj,{0xD8:6,0xE0:9})

if __name__=='__main__': unittest.main()
