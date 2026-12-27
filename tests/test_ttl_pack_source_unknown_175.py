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

m=load('ttl_option_maps_115')
class T(unittest.TestCase):
    def test_unknown_refused(self):
        with self.assertRaises(ValueError): m.pack_source(0x1234)
        with self.assertRaises(ValueError): m.pack_source(m.EMPTY_MAP)
    def test_known_still_works(self):
        self.assertEqual(m.pack_source(0x6509440),"immediate")
        self.assertEqual(m.pack_source(0x6509480),"got:0x458f68")

if __name__=='__main__': unittest.main()
