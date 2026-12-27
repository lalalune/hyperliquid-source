#!/usr/bin/env python3
"""A shard-only replacement must not rewrite (or add windows to) the index."""
import json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import byte_windows_io as mod

class IndexUntouched(unittest.TestCase):
    def test_shard_only_replacement_leaves_index_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "research/byte-windows").mkdir(parents=True)
            shard = root / "research/byte-windows/01.json"
            shard.write_text(json.dumps({"schema_version": 1, "windows": [{"id": "w1", "bytes": 1}]}) + "\n")
            index = root / "research/byte-windows.json"
            original = '{\n  "schema_version": 1,\n  "shards": ["research/byte-windows/01.json"]\n}\n'
            index.write_text(original)
            mod.replace_windows(root, {"w1": {"id": "w1", "bytes": 2}})
            self.assertEqual(index.read_text(), original)
            self.assertEqual(json.loads(shard.read_text())["windows"][0]["bytes"], 2)

if __name__ == "__main__":
    unittest.main()
