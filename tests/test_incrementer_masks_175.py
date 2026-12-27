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

m=load('incrementer_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad,call in [("MASK64",0xFF,lambda: m.site_disposition({0x70:5},0x100)),
                              ("MASK32",0xFF,lambda: m.increment_field70({0x70:5}))]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.increment_field70({0x70:0xFFFFFFFF}),0)
        obj={0x70:5}; self.assertIsNone(m.site_disposition(obj,1))
        self.assertEqual(obj[0x70],5)

if __name__=='__main__': unittest.main()
