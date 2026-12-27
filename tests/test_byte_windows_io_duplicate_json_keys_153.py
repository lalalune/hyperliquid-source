import importlib, importlib.util, json, os, sys, tempfile, unittest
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
b = load('byte_windows_io')
class T(unittest.TestCase):
    def registry(self, tmp):
        root = Path(tmp); (root / 'research').mkdir()
        path = root / 'research' / 'byte-windows.json'
        path.write_text(json.dumps({'windows': [{'id': 'a', 'note': 'old'}]}))
        return root, path
    def test_int_and_str_keys_must_not_write_duplicate_json_keys(self):
        # json.dumps respells the int key 1 as "1", so this entry was
        # written with the key "1" twice -- a registry the module's own
        # duplicate-key reader then refuses whole.
        with tempfile.TemporaryDirectory() as tmp:
            root, path = self.registry(tmp)
            before = path.read_text()
            with self.assertRaises(ValueError):
                b.replace_windows(root, {'a': {'id': 'a', 1: 'x', '1': 'y'}})
            self.assertEqual(path.read_text(), before)
    def test_plain_replacement_still_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, path = self.registry(tmp)
            b.replace_windows(root, {'a': {'id': 'a', 'note': 'new',
                                           'meta': {'n': [1, 2]}}})
            rows = json.loads(path.read_text())['windows']
            self.assertEqual(rows, [{'id': 'a', 'note': 'new',
                                     'meta': {'n': [1, 2]}}])
if __name__ == '__main__': unittest.main()
