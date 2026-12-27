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

m = load('realloc_insert_5d90f50_115')
class T(unittest.TestCase):
    def test_size_above_maximum_is_length_error(self):
        with self.assertRaises(m.LengthError):
            m.new_capacity_for_size(m.MAX_ELEMENTS + 1)
    def test_ordinary_growth_still_doubles(self):
        self.assertEqual(m.new_capacity_for_size(0), 1)
        self.assertEqual(m.new_capacity_for_size(3), 6)
if __name__ == '__main__': unittest.main()
