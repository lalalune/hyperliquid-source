import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from byte_windows_io import replace_windows


class NonfiniteShardTests(unittest.TestCase):
    def registry(self, root, shard_text):
        (root / "research").mkdir()
        shard = root / "research/shard.json"
        shard.write_text(shard_text)
        index = root / "research/byte-windows.json"
        index.write_text(json.dumps(
            {"schema_version": 1, "shards": ["research/shard.json"],
             "windows": [{"id": "b", "v": 1}]}) + "\n")
        return shard, index

    def test_nonfinite_untouched_shard_refuses_whole_replacement(self):
        # The reader (byte_progress.loads_evidence) refuses
        # NaN/Infinity/1e999 whole. Plain json.loads decoded them in
        # a shard this replacement does not rewrite, so the writer
        # succeeded and left a registry the reader rejects; a hit
        # shard or the index already failed at serialization.
        for token in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(token=token), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shard, index = self.registry(
                    root,
                    '{"schema_version":1,"windows":[{"id":"a",'
                    f'"score":{token}}}]}}' + "\n")
                before = (shard.read_bytes(), index.read_bytes())
                with self.assertRaises(ValueError):
                    replace_windows(root, {"b": {"id": "b", "v": 2}})
                self.assertEqual((shard.read_bytes(), index.read_bytes()),
                                 before)

    def test_finite_shard_still_replaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shard, index = self.registry(
                root, '{"schema_version":1,"windows":[{"id":"a",'
                      '"score":1.5}]}\n')
            replace_windows(root, {"b": {"id": "b", "v": 2}})
            self.assertIn('"v":2', index.read_text())


if __name__ == "__main__":
    unittest.main()
