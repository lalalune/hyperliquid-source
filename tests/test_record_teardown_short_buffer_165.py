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

m=load('record_teardown_593f0_115')
class T(unittest.TestCase):
    def test_buffer_shorter_than_range_is_refused(self):
        with self.assertRaises(ValueError):
            m.record_teardown({"elements":[[("short",)]*4],"buffer":0})
    def test_covering_buffer_still_frees(self):
        ops=m.record_teardown({"elements":[[("short",)]*4],"buffer":0x130})
        self.assertEqual(ops[-1],("free_buffer",0x130))

if __name__=='__main__': unittest.main()
