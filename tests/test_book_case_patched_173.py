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

m=load('book_insert_ring_115')
class T(unittest.TestCase):
    def test_unknown_field_refused(self):
        with self.assertRaises(ValueError): m.Case(seed=1).patched(bogus=2)
    def test_well_formed_still_works(self):
        case=m.Case(seed=1); out=case.patched(seed=2)
        self.assertEqual(out.seed,2); self.assertEqual(case.seed,1)

if __name__=='__main__': unittest.main()
