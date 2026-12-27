import importlib, importlib.util, os, sys, unittest
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('two_list_aggregate_115')
class Key(str): pass
class T(unittest.TestCase):
    def test_str_subclass_field_key_is_not_the_field(self):
        payload = m.Payload(1, 2, 3)
        payload.__dict__ = {Key("slot_a50"): 10, "slot_a58": 2, "direct": 3}
        with self.assertRaises(ValueError):
            m.element_terms(payload)
    def test_exact_fields_still_sum(self):
        self.assertEqual(m.element_terms(m.Payload(1, 2, 3)), 6)
        self.assertEqual(m.aggregate([m.Payload(1, 2, 3)], []), 6)
if __name__ == '__main__': unittest.main()
