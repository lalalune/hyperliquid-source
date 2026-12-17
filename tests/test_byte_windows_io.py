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
        (self.root / 'research').mkdir()
        self.shard = self.root / 'research/shard.json'
        self.index = self.root / 'research/byte-windows.json'
        self.shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}))
        self.index.write_text(json.dumps(
            {"shards": ["research/shard.json"], "windows": [{"id": "b", "v": 1}]}))

    def test_missing_id_leaves_every_file_untouched(self):
        before = (self.shard.read_bytes(), self.index.read_bytes())
        with self.assertRaisesRegex(KeyError, 'missing'):
            replace_windows(self.root, {"a": {"id": "a", "v": 2},
                                        "missing": {"id": "missing"}})
        self.assertEqual((self.shard.read_bytes(), self.index.read_bytes()), before)

    def test_replacement_id_must_match_its_key(self):
        before = (self.shard.read_bytes(), self.index.read_bytes())
        with self.assertRaisesRegex(ValueError, 'does not match'):
            replace_windows(self.root, {"a": {"id": "renamed", "v": 2}})
        self.assertEqual((self.shard.read_bytes(), self.index.read_bytes()), before)

    def test_replace_in_shard_and_index(self):
        replace_windows(self.root, {"a": {"id": "a", "v": 2},
                                    "b": {"id": "b", "v": 3}},
                        evidence_sha256="abc")
        self.assertEqual(json.loads(self.shard.read_text())["windows"],
                         [{"id": "a", "v": 2}])
        index = json.loads(self.index.read_text())
        self.assertEqual(index["windows"], [{"id": "b", "v": 3}])
        self.assertEqual(index["evidence_sha256"], "abc")


if __name__ == '__main__':
    unittest.main()
