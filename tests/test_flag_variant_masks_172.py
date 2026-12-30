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

m=load('flag_variant_115')
class T(unittest.TestCase):
    def test_rebound_masks_refused(self):
        for name,bad in [("MASK32",0xFFFF),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.flag_variant({0x10:5},0)
            finally: setattr(m,name,orig)
        del m.MASK32
        with self.assertRaises(ValueError): m.flag_variant({0x10:5},0)
        m.MASK32=(1<<32)-1
    def test_well_formed_still_works(self):
        self.assertEqual(m.flag_variant({0x10:5},0),4)
        self.assertEqual(m.flag_variant({0x10:5},1),3)
        self.assertEqual(m.site_disposition(3,3,1),"continue")

if __name__=='__main__': unittest.main()
