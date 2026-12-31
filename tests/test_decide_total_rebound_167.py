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

m=load('decide_rate_limiter_priority115')
class T(unittest.TestCase):
    def test_rebound_total_is_refused(self):
        saved=m.IO_TOTAL; m.IO_TOTAL=0
        try:
            with self.assertRaises(ValueError): m.decide(2,0)
        finally: m.IO_TOTAL=saved
    def test_ordinary_decision_still_runs(self):
        self.assertEqual(m.decide(2,4),2)
        self.assertEqual(m.decide(2,1),1)

if __name__=='__main__': unittest.main()
