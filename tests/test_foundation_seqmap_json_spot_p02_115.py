"Offline checks of the SeqMap<User, SpotUserState> JSON visitor 0x2b58580 (foundation part p02)."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02"
spec = importlib.util.spec_from_file_location("seqmap_json_spot_p02", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class SeqMapJsonSpotP02(unittest.TestCase):
    def test_packet_and_controls(self):
        r = verify.dk.verify_packet(PACKET, None, True)
        self.assertEqual((r["windows"], r["bytes"], r["raw_equal_bytes"]), (1, 1082, 968))
        self.assertEqual(r["controls_rejected"], 6)

    def test_withdrawn_rows_match_census(self):
        census = json.loads((PACKET / "census.json").read_bytes())
        self.assertEqual(json.loads(verify.WITHDRAWN.read_bytes()), dict(reason=verify.REASON, **verify.shard(census)))
        self.assertEqual([w["start"] for w in census["windows"]], [0x2b58580])
        self.assertTrue(all(w["fits"] == 1 and w["dependency"] is None for w in census["windows"]))


if __name__ == "__main__":
    unittest.main()
