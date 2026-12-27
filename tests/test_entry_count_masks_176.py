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

m=load('entry_count_field_getters_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad,call in [("MASK",0xFF,lambda: m.field_770_getter({"f770":0x100})),
                              ("SIGN64",1<<8,lambda: m.count_getter({"sub30":{"begin":0,"end":0x100}}))]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.field_770_getter({"f770":0x100}),(1,0x100))
        self.assertEqual(m.count_getter({"sub30":{"begin":0x1000,"end":0x1050}}),(1,5))

if __name__=='__main__': unittest.main()
