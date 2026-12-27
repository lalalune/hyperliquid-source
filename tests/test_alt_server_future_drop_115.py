import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-alt-server-future-drop-2a998b0"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location("alt_server_future_drop", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ServerFutureDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = packet.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_replay_and_corruption_controls(self):
        packet.facts(self.target)
        self.assertEqual(packet.self_test(self.target, self.doc, self.code), 1259)

    def test_sources_are_the_recorded_ones(self):
        for name, digest in self.doc["source_sha256"].items():
            self.assertEqual(packet.sha((PACKET / name).read_bytes()), digest)
        self.assertNotIn("source = ", (PACKET / "Cargo.lock").read_text())

    def test_shard_describes_the_records(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-evm-alt-w2.json").read_text())
        rows = {(r["start"], r["end"], r["target_body_sha256"], r["source_offset"]) for r in self.doc["records"]}
        mine = [w for w in as_registered(shard["windows"], PACKET.name) if PACKET.name in w["evidence"]]
        self.assertEqual(len(mine), 1)
        for w in mine:
            self.assertIn((w["start"], w["end"], w["target_body_sha256"], w["source"]["offset"]), rows)


if __name__ == "__main__":
    unittest.main()
