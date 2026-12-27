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

m=load('node_list_teardown_5aff0_115')
def holder(): return {"nodes":[{}],"begin":0x1000,"count":1,"inline":False}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("NODE_SIZE",0x99),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.destroy(holder())
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.destroy(holder()),
                         [("free",0x10),("zero",8),("free_span",8)])

if __name__=='__main__': unittest.main()
