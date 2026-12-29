import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from byte_windows_io import replace_windows


class ReplaceWindowsStringKeys(unittest.TestCase):
    def registry(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        index = root / 'research' / 'byte-windows.json'
        index.parent.mkdir(parents=True)
        index.write_text(json.dumps(
            {'schema_version': 1, 'windows': [{'id': 'a', 'start': 1}]}))
        return root, index

    def test_non_string_key_must_not_write_duplicate_json_keys(self):
        root, index = self.registry()
        before = index.read_text()
        # json.dumps respells 1 as "1", so this entry would land in the
        # registry with the key "1" twice.
        with self.assertRaises(ValueError):
            replace_windows(root, {'a': {'id': 'a', 1: 'x', '1': 'y'}})
        self.assertEqual(index.read_text(), before)

    def test_nested_non_string_key_is_refused(self):
        root, index = self.registry()
        before = index.read_text()
        with self.assertRaises(ValueError):
            replace_windows(root, {'a': {'id': 'a', 'rows': [{True: 'x'}]}})
        self.assertEqual(index.read_text(), before)

    def test_string_keys_still_replace(self):
        root, index = self.registry()
        replace_windows(root, {'a': {'id': 'a', 'start': 2}})
        rows = json.loads(index.read_text())['windows']
        self.assertEqual(rows, [{'id': 'a', 'start': 2}])


if __name__ == '__main__':
    unittest.main()
