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

import unittest
m = load('register_census_delta')
class T(unittest.TestCase):
    def test_data_window_without_span_is_refused(self):
        with self.assertRaises(SystemExit):
            m._data_rows({'data_windows': [{'id': 'data-1'}]},
                         'test registry', 'node115-census-')
    def test_well_formed_data_window_is_kept(self):
        rows = [{'id': 'data-1', 'target': 'node115', 'start': 0, 'end': 8}]
        self.assertEqual(
            m._data_rows({'data_windows': rows}, 'test registry',
                         'node115-census-'), rows)
if __name__ == '__main__': unittest.main()
