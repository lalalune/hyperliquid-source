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
class T(unittest.TestCase):
    def test_inverted_range_is_refused(self):
        with self.assertRaises(ValueError):
            m.buffer_inner_teardown({"buffer_begin":0x2000,"buffer_cap_end":0x1000})
    def test_well_formed_range_still_frees(self):
        self.assertEqual(m.buffer_inner_teardown({"buffer_begin":0x1000,"buffer_cap_end":0x1018}),
                         [("free_buffer",0x18),("free_inner",0x18)])

if __name__=='__main__': unittest.main()
