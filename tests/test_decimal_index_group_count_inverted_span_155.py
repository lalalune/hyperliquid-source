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

m = load('decimal_index_group_count_115')
class T(unittest.TestCase):
    def test_inverted_span_is_refused(self):
        with self.assertRaises(ValueError):
            m.decimal_index_group_count(10, [(16, 8)], b"0")
    def test_forward_span_still_counts(self):
        self.assertEqual(
            m.decimal_index_group_count(10, [(8, 24)], b"0"),
            (True, "2"))
if __name__ == '__main__': unittest.main()
