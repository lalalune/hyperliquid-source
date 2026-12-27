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

m=load('entry_count_field_getters_115')
class T(unittest.TestCase):
    def test_missing_fields_refuse_not_keyerror(self):
        with self.assertRaises(ValueError): m.count_getter({})
        with self.assertRaises(ValueError): m.count_getter({"sub30":{"begin":0}})
        with self.assertRaises(ValueError): m.signed_field_getter({})
        with self.assertRaises(ValueError): m.field_770_getter({})
        with self.assertRaises(ValueError): m.guarded_field_getter({"ptr":1})
        with self.assertRaises(ValueError): m.guarded_field_getter({"ptr":2,"sentinel":1})
    def test_well_formed_still_works(self):
        self.assertEqual(m.count_getter({"sub30":{"begin":0x1000,"end":0x1050}}),(1,5))
        self.assertEqual(m.guarded_field_getter({"ptr":0x2000,"sentinel":0x2000}),(1,0))
        self.assertEqual(m.field_770_getter({"f770":42}),(1,42))

if __name__=='__main__': unittest.main()
