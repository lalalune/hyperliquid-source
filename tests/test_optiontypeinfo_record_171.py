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

m=load('optiontypeinfo_statistics_115')
class T(unittest.TestCase):
    def test_rebound_record_constants_are_refused(self):
        for name,bad in [("MANAGER",1),("INVOKER",2),("TYPE_CUSTOM_SHARED_PTR",7)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.build_record(0,0,0)
            finally: setattr(m,name,orig)
    def test_well_formed_record_still_works(self):
        r=m.build_record(8,3,1)
        self.assertEqual(r["+0x18"],0x606FA80); self.assertEqual(r["+0x20"],0x60780A0)
        self.assertEqual(r["+0xa8"],22); self.assertEqual(r["+0xb0"],1|0x400)

if __name__=='__main__': unittest.main()
