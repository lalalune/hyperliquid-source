"""Tests for tools/byte_windows_io.py replace_windows atomicity."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_windows_io import replace_windows  # noqa: E402


def _registry(root):
    (root / "research").mkdir(parents=True)
    shard = root / "research" / "shard.json"
    shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n")
    index = root / "research" / "byte-windows.json"
    index.write_text(json.dumps(
        {"shards": ["research/shard.json"], "windows": [{"id": "b", "v": 2}]}) + "\n")
    return shard, index


class ReplaceWindows(unittest.TestCase):
    def test_missing_id_writes_nothing(self):
        # A missing id must refuse before any shard/index rewrite:
        # scanning-and-writing left "a" replaced, then raised.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = _registry(root)
            before = (shard.read_text(), index.read_text())
            with self.assertRaises(KeyError):
                replace_windows(root, {"a": {"id": "a", "v": 9},
                                       "missing": {"id": "missing"}})
            self.assertEqual((shard.read_text(), index.read_text()), before)

    def test_replaces_in_shard_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = _registry(root)
            replace_windows(root, {"a": {"id": "a", "v": 9},
                                   "b": {"id": "b", "v": 8}},
                            evidence_sha256="ab" * 32)
            self.assertEqual(json.loads(shard.read_text())["windows"],
                             [{"id": "a", "v": 9}])
            data = json.loads(index.read_text())
            self.assertEqual(data["windows"], [{"id": "b", "v": 8}])
            self.assertEqual(data["evidence_sha256"], "ab" * 32)


if __name__ == "__main__":
    unittest.main()
