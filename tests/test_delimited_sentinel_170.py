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

m=load('delimited_key_parse_eb60_115')
class T(unittest.TestCase):
    def test_rebound_sentinel_is_refused(self):
        m.SENTINEL=0
        with self.assertRaises(ValueError): m.parse_delimited_key("abc",0)
        m.SENTINEL=0xFFFFFFFFFFFFFFFF
    def test_rebound_mask_is_refused(self):
        m.MASK64=0xFF
        with self.assertRaises(ValueError): m.parse_delimited_key("5#k",0)
        m.MASK64=0xFFFFFFFFFFFFFFFF
    def test_well_formed_parse_still_works(self):
        self.assertEqual(m.parse_delimited_key("5#key",0),(5,"key"))
        self.assertEqual(m.parse_delimited_key("abc",0),(0xFFFFFFFFFFFFFFFF,""))

if __name__=='__main__': unittest.main()
