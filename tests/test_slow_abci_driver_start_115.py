import importlib.util
import json
from pathlib import Path
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-slow-abci-driver-start"
spec = importlib.util.spec_from_file_location("slow_abci_driver_start", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class SlowAbciDriverStartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = packet.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_replay_and_corruption_controls(self):
        packet.facts(self.target)
        self.assertEqual(packet.self_test(self.target, self.doc, self.code), 1107)

    def test_sources_are_the_recorded_ones(self):
        for name, digest in self.doc["source_sha256"].items():
            self.assertEqual(packet.sha((PACKET / name).read_bytes()), digest)
        self.assertNotIn("source = ", (PACKET / "Cargo.lock").read_text())

    def test_shard_describes_the_records(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-evm-alt-w2.json").read_text())
        rows = {(r["start"], r["end"], r["target_body_sha256"], r["source_offset"]) for r in self.doc["records"]}
        starts = {r["start"] for r in self.doc["records"]}
        mine = packet_rows(ROOT, [w for w in shard["windows"] if w["start"] in starts], PACKET.name)
        self.assertEqual(len(mine), 2)
        for w in mine:
            self.assertIn((w["start"], w["end"], w["target_body_sha256"], w["source"]["offset"]), rows)


if __name__ == "__main__":
    unittest.main()
