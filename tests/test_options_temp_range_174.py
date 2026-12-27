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

m=load('options_default_init_115')
class T(unittest.TestCase):
    def test_outside_refused(self):
        with self.assertRaises(ValueError): m.temp_bytes(232,1)
        with self.assertRaises(ValueError): m.temp_bytes(0,233)
        with self.assertRaises(ValueError): m.temp_bytes(200,100)
    def test_inside_still_works(self):
        self.assertEqual(len(m.temp_bytes(0,232)),232)
        self.assertEqual(m.temp_bytes(232,0),b"")

if __name__=='__main__': unittest.main()
