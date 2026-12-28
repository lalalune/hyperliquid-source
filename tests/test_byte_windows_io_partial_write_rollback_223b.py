import json, tempfile, unittest
from pathlib import Path
from unittest import mock
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("byte_windows_io")
class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        (self.root / "research").mkdir()
        self.shard = self.root / "research" / "shard.json"
        self.index = self.root / "research" / "byte-windows.json"
        self.shard.write_text(json.dumps({"windows": [{"id": "a", "v": 1}]}) + "\n")
        self.index.write_text(json.dumps({"shards": ["research/shard.json"], "windows": []}) + "\n")
    def tearDown(self): self.tmp.cleanup()
    def test_normal_replace(self):
        mod.replace_windows(self.root, {"a": {"id": "a", "v": 2}})
        self.assertEqual(json.loads(self.shard.read_text())["windows"][0]["v"], 2)
    def test_index_write_failure_rolls_back_shard(self):
        before_shard, before_index = self.shard.read_bytes(), self.index.read_bytes()
        real = Path.write_text
        def flaky(self_path, *a, **k):
            if self_path.name == "byte-windows.json":
                raise OSError("disk full")
            return real(self_path, *a, **k)
        with mock.patch.object(Path, "write_text", flaky):
            with self.assertRaises(OSError):
                mod.replace_windows(self.root, {"a": {"id": "a", "v": 2}})
        self.assertEqual(self.shard.read_bytes(), before_shard)
        self.assertEqual(self.index.read_bytes(), before_index)
if __name__ == "__main__": unittest.main()
