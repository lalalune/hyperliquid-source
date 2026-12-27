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
    def test_non_pointer_slot_is_refused(self):
        with self.assertRaises(ValueError):
            m.chunked_array_teardown({"slots":["chunk"],"inner_count":1})
    def test_pointer_slots_still_free(self):
        ops=m.chunked_array_teardown({"slots":[0x1000,None],"inner_count":1})
        self.assertEqual(ops,[("free_chunk",0x200),("free_chunk",0x200),("free_inner",8)])

if __name__=='__main__': unittest.main()
