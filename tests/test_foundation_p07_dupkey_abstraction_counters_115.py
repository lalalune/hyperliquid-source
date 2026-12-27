"Offline checks of the foundation-p07 SeqMap<User, AbstractionCounters> duplicate-key visitors."
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-p07-dupkey-abstraction-counters"
spec = importlib.util.spec_from_file_location("p07_dupkey_abstraction_counters", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class P07DupkeyAbstractionCounters(unittest.TestCase):
    def test_packet_and_controls(self):
        r = verify.dk.verify_packet(PACKET, None, True)
        self.assertEqual((r["windows"], r["bytes"], r["raw_equal_bytes"]), (2, 2070, 1848))
        self.assertEqual(r["controls_rejected"], 6)

    def test_shard_matches_census(self):
        census = json.loads((PACKET / "census.json").read_bytes())
        live = json.loads(verify.SHARD.read_bytes())
        live["windows"] = packet_rows(ROOT, live["windows"], PACKET.name)
        self.assertEqual(live, verify.shard(census))
        self.assertTrue(all(w["fits"] == 1 and w["dependency"] is None for w in census["windows"]))


if __name__ == "__main__":
    unittest.main()
