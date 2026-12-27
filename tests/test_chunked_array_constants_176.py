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

m=load('chunked_array_teardown_58fb0_115')
def holder(): return {"slots":[1,2],"inner_count":3}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("CHUNK_SIZE",0x99),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.chunked_array_teardown(holder())
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.chunked_array_teardown(holder()),
                         [("free_chunk",0x200),("free_chunk",0x200),("free_inner",24)])

if __name__=='__main__': unittest.main()
