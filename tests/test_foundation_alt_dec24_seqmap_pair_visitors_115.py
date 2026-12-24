"Offline checks of RE-001-node115-alt-dec24-seqmap-pair-visitors."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec24-seqmap-pair-visitors"
spec = importlib.util.spec_from_file_location("alt_dec24_seqmap_pair", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec24SeqmapPairVisitors(unittest.TestCase):
    def test_packet_and_controls(self):
        r = verify.dk.verify_packet(PACKET, None, True)
        self.assertEqual((r["windows"], r["bytes"], r["raw_equal_bytes"]), (10, 12695, 11424))
        self.assertEqual(r["controls_rejected"], 6)

    def test_shard_and_tables(self):
        census = json.loads((PACKET / "census.json").read_bytes())
        self.assertEqual(json.loads(verify.SHARD.read_bytes()), verify.shard(census))
        self.assertEqual([w["start"] for w in census["windows"]], sorted(verify.MAPS))
        self.assertTrue(all(set(w["builds"]) <= set(verify.BUILDS) for w in census["windows"]))

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
