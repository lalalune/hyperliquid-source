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

m=load('composite_env_maps_115')
class T(unittest.TestCase):
    def test_unknown_map_refused(self):
        with self.assertRaises(ValueError): m.option_type(0x1234)
        with self.assertRaises(ValueError): m.verification(0x1234)
    def test_known_map_still_works(self):
        self.assertEqual(m.option_type(0x6504C60),0x1A)
        self.assertEqual(m.verification(0x6504C60),1)
        self.assertIsNone(m.lookup(0x1234,"target"))

if __name__=='__main__': unittest.main()
