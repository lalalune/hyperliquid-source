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

m=load('stats_history_size_525d0_115')
class T(unittest.TestCase):
    def test_mutated_negative_capacity_is_refused(self):
        e=m.Entry(False,100); e.capacity=-40
        h=m.History([m.Slice([e])])
        with self.assertRaises(ValueError): m.stats_history_size(h)
    def test_ordinary_heap_entry_still_sizes(self):
        h=m.History([m.Slice([m.Entry(False,100)])])
        self.assertEqual(m.stats_history_size(h),0x38+140)

if __name__=='__main__': unittest.main()
