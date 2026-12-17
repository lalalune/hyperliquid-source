"""An unknown id must refuse before any shard is rewritten."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from byte_windows_io import replace_windows


class ReplaceWindowsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research/byte-windows').mkdir(parents=True)
        self.shard = self.root / 'research/byte-windows/s1.json'
        self.shard.write_text(json.dumps(
            {'windows': [{'id': 'a', 'v': 1}, {'id': 'b', 'v': 1}]}))
        self.index = self.root / 'research/byte-windows.json'
        self.index.write_text(json.dumps({
            'shards': ['research/byte-windows/s1.json'],
            'windows': [{'id': 'c', 'v': 1}]}))

    def test_unknown_id_leaves_every_file_untouched(self):
        before = (self.shard.read_bytes(), self.index.read_bytes())
        with self.assertRaisesRegex(KeyError, 'missing'):
            replace_windows(self.root, {'a': {'id': 'a', 'v': 2},
                                        'missing': {'id': 'missing', 'v': 9}})
        self.assertEqual((self.shard.read_bytes(), self.index.read_bytes()),
                         before)

    def test_known_ids_replace_in_shard_and_index(self):
        replace_windows(self.root, {'a': {'id': 'a', 'v': 2},
                                    'c': {'id': 'c', 'v': 3}})
        shard = json.loads(self.shard.read_text())
        index = json.loads(self.index.read_text())
        self.assertEqual(shard['windows'],
                         [{'id': 'a', 'v': 2}, {'id': 'b', 'v': 1}])
        self.assertEqual(index['windows'], [{'id': 'c', 'v': 3}])


if __name__ == '__main__':
    unittest.main()
