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

m=load('aggregate_sum_getter_115')
class T(unittest.TestCase):
    def test_missing_fields_refuse_not_keyerror(self):
        with self.assertRaises(ValueError): m.aggregate_sum({"groups":[]})
        with self.assertRaises(ValueError): m.aggregate_sum({"count":1})
        with self.assertRaises(ValueError): m.forwarding_stub({})
        with self.assertRaises(ValueError): m.aggregate_sum_getter({},[0])
    def test_well_formed_sum_still_works(self):
        self.assertEqual(m.aggregate_sum({"count":1,"groups":[[3,4]]}),7)

if __name__=='__main__': unittest.main()
