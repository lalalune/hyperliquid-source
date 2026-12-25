"""Offline replay of the #115 EVM wire encoder matches."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-evm-wire-encoders"
spec = importlib.util.spec_from_file_location("evm_wire_encoders_packet", PACKET / "rebuild.py")
wrapper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrapper)
packet = wrapper.packet


class EvmWireEncoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.base.Image(packet.base.NODE.read_bytes())
        cls.records = json.loads((PACKET / "comparison.json").read_text())["records"]
        cls.data = (PACKET / "bodies.bin").read_bytes()

    def test_records_replay_and_controls_are_rejected(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual(total["functions"], len(self.records))
        self.assertTrue(all(packet.controls(self.image, self.records, self.data).values()))

    def test_windows_are_the_records(self):
        shard = json.loads((ROOT / packet.SHARD).read_text())["windows"]
        def unwrap_wire(w):
            cur = w
            while "prior_candidate" in cur and cur.get("evidence") != "research/work-items/RE-002-node115-evm-wire-encoders/comparison.json":
                cur = cur["prior_candidate"]
            return cur
        self.assertEqual([unwrap_wire(w) for w in shard], packet.windows(self.image, self.records))
        self.assertTrue(all(w["id"].startswith("node115-evm-wire-encode-") for w in shard))
        self.assertTrue(all("trading state" not in w["label"] for w in shard))

    def test_the_lockfile_uses_vendored_sources_only(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
