"Offline checks of the SeqMap sequence visitors (allocator-api2 free path)."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-seqmap-bin-visitors"
spec = importlib.util.spec_from_file_location("seqmap_bin_visitors", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SeqMapBinVisitors(unittest.TestCase):
    def test_packet_and_controls(self):
        r = verify.dk.verify_packet(PACKET, None, True)
        self.assertEqual((r["windows"], r["bytes"], r["raw_equal_bytes"]), (31, 35411, 31810))
        self.assertEqual(r["controls_rejected"], 6)

    def test_shard_matches_census(self):
        census = json.loads((PACKET / "census.json").read_bytes())
        self.assertEqual(json.loads(verify.SHARD.read_bytes()), verify.shard(census))
        self.assertTrue(all(w["fits"] == 1 and w["dependency"] is None for w in census["windows"]))


if __name__ == "__main__":
    unittest.main()
