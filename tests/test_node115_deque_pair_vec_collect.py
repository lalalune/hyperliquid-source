import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deque-pair-vec-collect"


class DequePairVecCollect(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("deque_pair_vec_collect", PACKET / "verify.py")
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_windows_are_relocation_qualified(self):
        self.packet.verify()

    def test_shard_is_listed_once(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertEqual(reg["shards"].count(self.packet.SHARD), 1)
        shard = json.loads((ROOT / self.packet.SHARD).read_text())["windows"]
        self.assertEqual(sorted(w["start"] for w in shard), sorted(self.packet.COPIES))
        self.assertTrue(all(w["dependency"] == "rust-alloc" for w in shard))


if __name__ == "__main__":
    unittest.main()
