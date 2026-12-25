import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-alt-owner-drops-2dd9aa0"
spec = importlib.util.spec_from_file_location("alt_owner_drops", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class OwnerDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = packet.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_replay_and_corruption_controls(self):
        packet.facts(self.target)
        self.assertEqual(packet.self_test(self.target, self.doc, self.code), 3261)

    def test_sources_are_the_recorded_ones(self):
        for name, digest in self.doc["source_sha256"].items():
            self.assertEqual(packet.sha((PACKET / name).read_bytes()), digest)
        self.assertNotIn("source = ", (PACKET / "Cargo.lock").read_text())

    def test_shard_describes_the_records(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-evm-alt-w2.json").read_text())
        rows = {(r["start"], r["end"], r["target_body_sha256"], r["source_offset"]) for r in self.doc["records"]}
        mine = [w.get("prior_candidate") or w for w in shard["windows"] if PACKET.name in (w.get("prior_candidate") or w)["evidence"]]
        self.assertEqual(len(mine), 4)
        for w in mine:
            self.assertIn((w["start"], w["end"], w["target_body_sha256"], w["source"]["offset"]), rows)


if __name__ == "__main__":
    unittest.main()
