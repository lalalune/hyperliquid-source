"""replace_windows must not partially rewrite the registry on a missing id."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_windows_io import replace_windows


class ReplaceWindowsTests(unittest.TestCase):
    def _registry(self, root):
        (root / "research").mkdir()
        shard = root / "research" / "shard.json"
        shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n", encoding="utf-8")
        index = root / "research" / "byte-windows.json"
        index.write_text(
            json.dumps({"shards": ["research/shard.json"], "windows": [{"id": "b", "v": 2}]}) + "\n",
            encoding="utf-8",
        )
        return shard, index

    def test_missing_id_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaises(KeyError):
                replace_windows(root, {"a": {"id": "a", "v": 9}, "missing": {"id": "missing"}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)

    def test_id_duplicated_across_shards_replaces_everywhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "research").mkdir()
            shards = []
            for name in ("shard1.json", "shard2.json"):
                shard = root / "research" / name
                shard.write_text(
                    json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                    encoding="utf-8",
                )
                shards.append(shard)
            index = root / "research" / "byte-windows.json"
            index.write_text(
                json.dumps(
                    {
                        "shards": ["research/shard1.json", "research/shard2.json"],
                        "windows": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            replace_windows(root, {"a": {"id": "a", "v": 9}})
            for shard in shards:
                self.assertEqual(
                    json.loads(shard.read_text())["windows"], [{"id": "a", "v": 9}]
                )

    def test_replacement_with_mismatched_id_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaises(ValueError):
                replace_windows(root, {"a": {"id": "renamed", "v": 9}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)

    def test_known_ids_replace_in_shard_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            replace_windows(root, {"a": {"id": "a", "v": 9}, "b": {"id": "b", "v": 8}})
            self.assertEqual(json.loads(shard.read_text())["windows"], [{"id": "a", "v": 9}])
            self.assertEqual(json.loads(index.read_text())["windows"], [{"id": "b", "v": 8}])


if __name__ == "__main__":
    unittest.main()
