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
class T(unittest.TestCase):
    def test_wrapping_count_is_refused(self):
        with self.assertRaises(ValueError):
            m.chunked_array_teardown({"slots":[],"inner_count":1<<61})
    def test_ordinary_count_still_frees(self):
        self.assertEqual(m.chunked_array_teardown({"slots":[1],"inner_count":3}),
                         [("free_chunk",0x200),("free_inner",24)])

if __name__=='__main__': unittest.main()
