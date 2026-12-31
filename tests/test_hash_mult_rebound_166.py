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

m=load('hash_entry_61c34a0_115')
class T(unittest.TestCase):
    def test_rebound_multiplier_is_refused(self):
        saved=m.MULT; m.MULT=1
        try:
            with self.assertRaises(ValueError): m.hash_entry(b"abcd",0)
        finally: m.MULT=saved
    def test_ordinary_hash_still_answers(self):
        self.assertEqual(m.hash_entry(b"",7),7)
        self.assertIsInstance(m.hash_entry(b"abcd",0),int)

if __name__=='__main__': unittest.main()
