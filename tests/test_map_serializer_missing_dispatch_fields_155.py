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

m = load('map_serializer_7630_115')
ENTRY = {"verification": 0, "flags": 0, "type": 21,
         "name": "a", "value": "1"}
class T(unittest.TestCase):
    def test_missing_rec_bits_and_status_are_not_defaults(self):
        with self.assertRaises(ValueError):
            m.serialize_map([dict(ENTRY)], opts_plus04=1)
        full = dict(ENTRY, rec_d9_bit0=False, rec_d9_bit7=False)
        with self.assertRaises(ValueError):
            m.serialize_map([full], opts_plus04=1)
    def test_complete_entry_still_emits(self):
        full = dict(ENTRY, rec_d9_bit0=False, rec_d9_bit7=False,
                    serialize_error=0)
        self.assertEqual(m.serialize_map([full], opts_plus04=1),
                         (0, "a=1; "))
if __name__ == '__main__': unittest.main()
