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

m=load('map_probe_symbols')
class T(unittest.TestCase):
    def test_dyn_without_bounds_is_refused(self):
        with self.assertRaises(ValueError): m.portable_name('_RIC3fooDEL_E')
    def test_dyn_with_bound_still_portable(self):
        self.assertEqual(m.portable_name('_RIC3fooDC3barEL_E'),
                         '_RIC3fooDC3barEL_E')

if __name__=='__main__': unittest.main()
