"""Controls for the node #115 alloy-consensus 2.1.1 TxHashable::tx_hash comparisons (RE-002-node115-alloy-typed-tx-hash)."""
import importlib.util
import json
from pathlib import Path
import unittest

from registry_history import packet_row

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloy-typed-tx-hash"
spec = importlib.util.spec_from_file_location("alloy_typed_tx_hash", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class AlloyTypedTxHashTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.recorded = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.bodies = packet.load(cls.recorded)

    def test_recorded_comparison(self):
        self.assertEqual(packet.build_records(self.image, self.bodies), self.recorded)
        records = self.recorded["records"]
        self.assertEqual([r["comparison"]["bytes"] for r in records], [1253, 1253, 1254, 1254])
        self.assertEqual(sum(r["comparison"]["raw_equal_bytes"] for r in records), 4510)

    def test_controls(self):
        packet.controls(self.image, self.bodies)

    def test_registry_rows(self):
        shard = json.loads(packet.SHARD.read_text(encoding='utf-8'))
        rows = [packet_row(self, w, PACKET.name) for w in shard["windows"]]
        self.assertEqual(rows, packet.windows(self.recorded))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x176F0B0, 0x176F5A0])
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(packet.SHARD.relative_to(ROOT).as_posix(), index["shards"])

    def test_already_registered_extents_are_not_registered_again(self):
        live = set()
        for path in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(path.read_text(encoding='utf-8')).get("windows", []):
                if w.get("start") in packet.ALREADY_REGISTERED:
                    live.add((w["start"], w["id"]))
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        for w in index.get("windows", []):
            if w.get("start") in packet.ALREADY_REGISTERED:
                live.add((w["start"], w["id"]))
        self.assertEqual(live, set(packet.ALREADY_REGISTERED.items()))

    def test_harness_pins(self):
        lock = (PACKET / "harness/Cargo.lock").read_text(encoding='utf-8')
        for name, version in (("alloy-consensus", "2.1.1"), ("alloy-primitives", "1.7.3"), ("keccak-asm", "0.1.6"),
                              ("ruint", "1.18.0"), ("alloy-trie", "0.9.5"), ("bytes", "1.11.1")):
            self.assertIn(f"name = \"{name}\"\nversion = \"{version}\"", lock)


if __name__ == "__main__":
    unittest.main()
