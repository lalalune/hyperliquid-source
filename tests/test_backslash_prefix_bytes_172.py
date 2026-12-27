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

m=load('backslash_root_prefix_141c3a0_115')
class T(unittest.TestCase):
    def test_rebound_bytes_refused(self):
        for name,bad in [("BACKSLASH",0x2F),("COLON",0x3B)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.backslash_root_prefix(b"C:\\x")
            finally: setattr(m,name,orig)
    def test_well_formed_still_works(self):
        self.assertTrue(m.backslash_root_prefix(b"C:\\x"))
        self.assertTrue(m.backslash_root_prefix(b"\\share"))
        self.assertFalse(m.backslash_root_prefix(b"C:/x"))

if __name__=='__main__': unittest.main()
