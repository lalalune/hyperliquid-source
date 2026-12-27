import importlib, importlib.util, json, os, sys, unittest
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
m = load('byte_window_overlaps')
class T(unittest.TestCase):
    def collect(self, files):
        return m.collect(lambda path: files.get(path))
    def test_index_without_windows_is_malformed_not_clean(self):
        # {} used to collect zero extents: the documented clean report.
        with self.assertRaises(SystemExit) as caught:
            self.collect({m.REG: b'{}'})
        self.assertEqual(caught.exception.code, 2)
        with self.assertRaises(SystemExit) as caught:
            self.collect({m.REG: b'{"windows": []}', m.DATA_REG: b'{}'})
        self.assertEqual(caught.exception.code, 2)
    def test_indexes_with_window_lists_still_collect(self):
        files = {m.REG: json.dumps({'windows': [
                     {'id': 'a', 'target': 'node115', 'start': 16, 'end': 32}]}).encode(),
                 m.DATA_REG: json.dumps({'data_windows': [
                     {'id': 'd', 'target': 'node115', 'address': 64, 'size': 8}]}).encode()}
        self.assertEqual(self.collect(files),
                         [(16, 32, 'a', m.REG), (64, 72, 'd', m.DATA_REG)])
if __name__ == '__main__': unittest.main()
