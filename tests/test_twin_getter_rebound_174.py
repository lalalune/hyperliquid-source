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

m=load('twin_entry_sum_getters_115')
def outer(): return {"member788":{"sub30":{"entries":[{"f10":1,"e50":2}]}}}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        orig=m.getter_a; m.getter_a=lambda entries: 999
        try:
            with self.assertRaises(ValueError): m.run_getter(m.getter_a,outer())
            self.assertEqual(m.run_getter(orig,outer()),(1,63))
        finally: m.getter_a=orig

if __name__=='__main__': unittest.main()
