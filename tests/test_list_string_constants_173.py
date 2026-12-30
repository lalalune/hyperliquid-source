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

m=load('list_string_teardown_59780_115')
def holder(): return {"nodes":[("short",),("heap",5)],"buffer":"inline","count":2}
class T(unittest.TestCase):
    def test_rebound_constants_refused(self):
        for name,bad in [("NODE_SIZE",0x10),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.list_string_teardown(holder())
            finally: setattr(m,name,orig)
    def test_well_formed_still_works(self):
        ops=m.list_string_teardown(holder())
        self.assertIn((1,"free_string",6),ops); self.assertIn((0,"free_node",0x38),ops)
        self.assertIn(("memset_buffer",16),ops); self.assertEqual(ops[-1],"return_inline_buffer")

if __name__=='__main__': unittest.main()
