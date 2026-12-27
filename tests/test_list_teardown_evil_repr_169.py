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
class Evil:
    def __repr__(self): raise RuntimeError("repr exploded")
class T(unittest.TestCase):
    def test_refusal_does_not_render_holder(self):
        with self.assertRaises(ValueError):
            m.list_teardown({"nodes":Evil(),"count":0})
    def test_well_formed_holder_still_tears_down(self):
        self.assertEqual(m.list_teardown({"nodes":1,"count":2,"buffer_inline":True}),
                         [("free_node",0x18),("memset_buffer",16),("clear_list_slots",)])

if __name__=='__main__': unittest.main()
