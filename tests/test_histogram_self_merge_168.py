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

m=load('histogram_stats_115')
class T(unittest.TestCase):
    def test_self_merge_is_refused(self):
        h=m.Histogram(); h.add(5)
        with self.assertRaises(ValueError): h.merge(h)
        self.assertEqual(h.count,1); self.assertEqual(h.sum,5)
    def test_distinct_merge_still_works(self):
        a=m.Histogram(); a.add(5); b=m.Histogram(); b.add(7)
        self.assertTrue(a.merge(b)); self.assertEqual(a.count,2); self.assertEqual(a.sum,12)

if __name__=='__main__': unittest.main()
