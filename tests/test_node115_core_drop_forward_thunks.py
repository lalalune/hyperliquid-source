import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-core-drop-forward-thunks"


class CoreDropForwardThunks(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("core_drop_forward_thunks", PACKET / "thunks.py")
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_thunks_are_relocation_qualified(self):
        self.packet.verify()

    def test_shard_is_listed_once(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertEqual(reg["shards"].count(self.packet.SHARD), 1)
        shard = json.loads((ROOT / self.packet.SHARD).read_text())["windows"]
        self.assertEqual(len(shard), 28)
        self.assertTrue(set(w["start"] for w in shard) <= set(self.packet.CANDIDATES))
        self.assertTrue(all(w["dependency"] == "rust-core" for w in shard))


if __name__ == "__main__":
    unittest.main()
