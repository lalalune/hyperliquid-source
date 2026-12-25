import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-twap-step-bodies-5a13910"
spec = importlib.util.spec_from_file_location("twap_step_bodies", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class TwapStepBodiesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = packet.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_replay_and_corruption_controls(self):
        packet.facts(self.target)
        self.assertEqual(packet.self_test(self.target, self.doc, self.code), 6148)

    def test_sources_are_the_recorded_ones(self):
        for name, digest in self.doc["source_sha256"].items():
            self.assertEqual(packet.sha((PACKET / name).read_bytes()), digest)
        self.assertNotIn("source = ", (PACKET / "Cargo.lock").read_text())

    def test_shard_describes_the_records(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-evm-alt-w3.json").read_text())
        def _orig(w):
            while not str(w.get("source", {}).get("path", "")).startswith("research/work-items/RE-006-node115-twap-step-bodies-5a13910/") and "prior_candidate" in w:
                w = w["prior_candidate"]
            return w
        self.assertEqual([(w["start"], w["end"], w["target_body_sha256"], _orig(w)["source"]["offset"]) for w in shard["windows"]],
                         [(r["start"], r["end"], r["target_body_sha256"], r["source_offset"]) for r in self.doc["records"]])


if __name__ == "__main__":
    unittest.main()
