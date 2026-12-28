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

m=load('plain_field_getters_115')
class T(unittest.TestCase):
    def test_missing_fields_refuse_not_keyerror(self):
        with self.assertRaises(ValueError): m.getter_a({},[0])
        with self.assertRaises(ValueError): m.getter_a({"field788":{}},[0])
        with self.assertRaises(ValueError): m.getter_a({"field788":{"field30":{}}},[0])
        with self.assertRaises(ValueError): m.getter_f({"field788":{}},[0])
        with self.assertRaises(ValueError): m.getter_c({"field788":{"field8e8":{}}},[0])
    def test_well_formed_and_unread_arms_still_work(self):
        out=[0]; self.assertEqual(m.getter_a({"field788":{"field30":{"fieldb30":0xFFFFFFFF}}},out),1)
        self.assertEqual(out,[-1])
        out=[0]; m.getter_f({"field788":{"field928":7}},out); self.assertEqual(out,[7])

if __name__=='__main__': unittest.main()
