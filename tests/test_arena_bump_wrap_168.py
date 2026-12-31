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

m=load('arena_allocate_aligned_115')
class T(unittest.TestCase):
    def test_wrapping_bump_is_refused(self):
        a=m.Arena115(cursor=(1<<64)-16, remaining=64, end=0)
        with self.assertRaises(ValueError): a.allocate_aligned(32,0,None)
        self.assertEqual(a.cursor,(1<<64)-16)
    def test_ordinary_bump_still_allocates(self):
        a=m.Arena115(cursor=0x1000, remaining=64, end=0x1040)
        self.assertEqual(a.allocate_aligned(8,0,None),0x1000)
        self.assertEqual(a.cursor,0x1008)

if __name__=='__main__': unittest.main()
