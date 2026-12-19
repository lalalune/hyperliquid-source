import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-abci-root-bytes-drop"


class AbciRootBytesDrop(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("abci_root_bytes_drop", PACKET / "root_drop.py")
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_four_copies_are_raw_equal(self):
        self.packet.verify()

    def test_shard_is_listed_once(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertEqual(reg["shards"].count(self.packet.SHARD), 1)
        shard = json.loads((ROOT / self.packet.SHARD).read_text())["windows"]
        self.assertEqual([w["start"] for w in shard], self.packet.STARTS)
        self.assertTrue(all(w["dependency"] == "rust-core" and w["component"] == "abci" for w in shard))


if __name__ == "__main__":
    unittest.main()
