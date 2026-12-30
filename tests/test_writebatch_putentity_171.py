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

m=load('writebatch_ops_115')
class T(unittest.TestCase):
    def test_rebound_status_constants_are_refused(self):
        for name,bad in [("INVALID_ARGUMENT",0),("KEY_TOO_LARGE_MSG","x"),("ENTITY_TOO_LARGE_MSG","y")]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.check_putentity_sizes(1<<32,0)
            finally: setattr(m,name,orig)
    def test_well_formed_sizes_still_work(self):
        s=m.check_putentity_sizes(1<<32,0)
        self.assertEqual((s.code,s.message),(4,"key is too large"))
        s=m.check_putentity_sizes(0,1<<32)
        self.assertEqual((s.code,s.message),(4,"wide column entity is too large"))
        self.assertIsNone(m.check_putentity_sizes(10,10))

if __name__=='__main__': unittest.main()
