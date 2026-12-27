import unittest
import importlib, importlib.util, os, sys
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
b = load('byte_window_overlaps')
def collect_with(index_text):
    return b.collect(lambda path: index_text if path == b.REG else None)
class T(unittest.TestCase):
    def test_nonfinite_json_constants_are_malformed(self):
        for text in ('{"windows": [], "note": NaN}',
                     '{"windows": [], "note": Infinity}',
                     '{"windows": [], "note": -Infinity}',
                     '{"windows": [], "note": 1e999}'):
            with self.subTest(text=text):
                with self.assertRaises(SystemExit) as cm:
                    collect_with(text)
                self.assertEqual(cm.exception.code, 2)
    def test_clean_registry_still_clean(self):
        self.assertEqual(collect_with('{"windows": []}'), [])
if __name__ == '__main__': unittest.main()
