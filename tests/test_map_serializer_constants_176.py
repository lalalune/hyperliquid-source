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

m=load('map_serializer_7630_115')
def call(): return m.dispatch_full(0,0x2000,21,1,2,False,False)
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("FLAGS_SKIP_BIT",0),("TYPE_21",99)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(call()[0],m.SKIP)
        self.assertEqual(m.dispatch_full(0,0,21,1,2,False,False)[0],m.BLOCK_C)

if __name__=='__main__': unittest.main()
