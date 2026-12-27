"""Offline replay of the p12 Clearinghouse MessagePack struct-map writer matches (RE-002, issue 11389)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p12-clearinghouse-rmp"
spec = importlib.util.spec_from_file_location("p12_clearinghouse_rmp_packet", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ClearinghouseRmp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.base.Image(packet.base.NODE.read_bytes())
        cls.records = json.loads((PACKET / "comparison.json").read_text())["records"]
        cls.data = (PACKET / "bodies.bin").read_bytes()

    def test_records_replay_and_controls_are_rejected(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual((total["functions"], total["bytes"], total["raw_equal"]), (4, 6858, 6026))
        self.assertEqual(total["checked_operands"], 68)
        self.assertEqual(sorted(r["start"] for r in self.records), [0x274FBA0, 0x27502F0, 0x5AEC1F0, 0x5AEC940])
        self.assertTrue(all(packet.controls(self.image, self.records, self.data).values()))

    def test_functions_outside_the_scope_are_rejected(self):
        record = copy.deepcopy(self.records[0])
        end = packet.SCOPE.pop(record["start"])
        try:
            with self.assertRaisesRegex(ValueError, "scope"):
                packet.measure(self.image, [record], self.data)
        finally:
            packet.SCOPE[record["start"]] = end

    def test_windows_are_the_records(self):
        shard = json.loads((ROOT / packet.SHARD).read_text())["windows"]
        shard = packet_rows(ROOT, shard, PACKET.name)
        self.assertEqual(shard, packet.windows(self.image, self.records))
        self.assertTrue(all(w["component"] == "risk" and "dependency" not in w for w in shard))

    def test_the_lockfile_uses_vendored_sources_only(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
