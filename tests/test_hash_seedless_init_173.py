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

m=load('hash_seedless_61c2890_115')
class T(unittest.TestCase):
    def test_mutated_init_refused(self):
        orig=m.INIT[0]; m.INIT[0]=1
        try:
            with self.assertRaises(ValueError): m.hash_seedless(bytes(241))
        finally: m.INIT[0]=orig
    def test_well_formed_still_works(self):
        h=m.hash_seedless(bytes(241))
        self.assertTrue(0 <= h < (1<<64)); self.assertEqual(h,m.hash_seedless(bytes(241)))
        self.assertEqual(len(m.final_acc(bytes(241))),8)

if __name__=='__main__': unittest.main()
