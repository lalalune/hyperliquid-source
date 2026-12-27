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

m=load('blob_file_report_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad,call in [("MASK",0xFF,lambda: m.leaf_value(0x100)),
                              ("MAX_STRING_SIZE",1<<70,lambda: m.check_append_room(0,1<<65))]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.leaf_value(0),62)
        self.assertIsNone(m.check_append_room(0,1))

if __name__=='__main__': unittest.main()
