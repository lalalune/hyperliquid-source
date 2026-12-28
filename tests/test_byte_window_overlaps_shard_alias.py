import sys, unittest
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import byte_window_overlaps as mod
class Run682(unittest.TestCase):
    def _collect(self, shards):
        files = {mod.REG: json.dumps({"windows": [], "shards": shards})}
        def read(path):
            if path == mod.DATA_REG:
                return None
            return files.get(path, json.dumps({"windows": []}))
        return mod.collect(read)
    def test_shard_aliases_refuse(self):
        for shards in (["s.json", "s.json."], ["s.json", "s.json "],
                       ["s.json", "s.json:stream"],
                       ["caf\u00e9.json", "cafe\u0301.json"]):
            with self.subTest(shards=shards):
                with self.assertRaises(SystemExit) as ctx:
                    self._collect(shards)
                self.assertEqual(ctx.exception.code, 2)
    def test_canonical_control(self):
        self.assertEqual(self._collect(["s.json"]), [])
if __name__ == "__main__":
    unittest.main()
