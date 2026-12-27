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

m=load('mutex_wrappers_115')
class T(unittest.TestCase):
    def test_rebound_accepted_set_is_refused(self):
        m.ACCEPTED_RESULTS=frozenset((0,16,110,5))
        with self.assertRaises(ValueError): m.lock(1,5,"boom")
        m.ACCEPTED_RESULTS=frozenset((0,16,110))
    def test_well_formed_wrapper_still_works(self):
        self.assertEqual(m.lock(1,0),("ok",[]))
        status,events=m.lock(1,5,"boom")
        self.assertEqual(status,"fatal"); self.assertEqual(events[-1],"abort")

if __name__=='__main__': unittest.main()
