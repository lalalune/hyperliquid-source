"""replace_windows must not rewrite a file outside the registry via a hardlink."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_windows_io import replace_windows


class HardlinkedRegistryTests(unittest.TestCase):
    def _registry(self, root):
        (root / "research").mkdir()
        shard = root / "research" / "shard.json"
        shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n",
                         encoding="utf-8")
        index = root / "research" / "byte-windows.json"
        index.write_text(
            json.dumps({"shards": ["research/shard.json"], "windows": []}) + "\n",
            encoding="utf-8")
        return shard, index

    def test_hardlinked_index_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            outside = root / "other.json"
            os.link(index, outside)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaisesRegex(ValueError, "index is hardlinked"):
                replace_windows(root, {"a": {"id": "a", "v": 9}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)
            self.assertEqual(outside.read_bytes(), before[1])

    def test_hardlinked_shard_being_rewritten_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self._registry(root)
            outside = root / "other.json"
            os.link(shard, outside)
            before = (shard.read_bytes(), index.read_bytes())
            with self.assertRaisesRegex(ValueError, "shard is hardlinked"):
                replace_windows(root, {"a": {"id": "a", "v": 9}})
            self.assertEqual((shard.read_bytes(), index.read_bytes()), before)
            self.assertEqual(outside.read_bytes(), before[0])


if __name__ == "__main__":
    unittest.main()
