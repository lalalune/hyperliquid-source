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

m=load('list_teardown_596f0_115')
class T(unittest.TestCase):
    def test_huge_chain_refused(self):
        with self.assertRaises(ValueError):
            m.list_teardown({"nodes":1_000_001,"count":1,"buffer_inline":True})
    def test_short_chain_still_works(self):
        ops=m.list_teardown({"nodes":2,"count":1,"buffer_inline":True})
        self.assertEqual(ops,[("free_node",0x18),("free_node",0x18),
                              ("memset_buffer",8),("clear_list_slots",)])

if __name__=='__main__': unittest.main()
