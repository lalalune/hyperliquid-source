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

m=load('buffer_inner_teardown_58ed0_115')
def holder(): return {"buffer_begin":0x1000,"buffer_cap_end":0x1018}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("INNER_SIZE",0x99),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.buffer_inner_teardown(holder())
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.buffer_inner_teardown(holder()),
                         [("free_buffer",0x18),("free_inner",0x18)])
        self.assertEqual(m.buffer_inner_teardown(None),[])

if __name__=='__main__': unittest.main()
