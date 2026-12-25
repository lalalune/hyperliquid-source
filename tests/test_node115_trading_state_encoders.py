"""Offline replay of the #115 trading-state encoder matches."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-trading-state-encoders"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location("trading_state_encoders_packet", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class TradingStateEncoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.base.Image(packet.base.NODE.read_bytes())
        cls.records = json.loads((PACKET / "comparison.json").read_text())["records"]
        cls.data = (PACKET / "bodies.bin").read_bytes()

    def test_records_replay_and_controls_are_rejected(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual(total["functions"], len(self.records))
        self.assertGreater(total["checked_operands"], 0)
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
        shard = as_registered(json.loads((ROOT / packet.SHARD).read_text())["windows"], PACKET.name)
        # prior_candidate archives a copy entry a compiled window replaced (registry rule); it is not derived from the records.
        shard = [{k: v for k, v in w.items() if k != 'prior_candidate'} for w in shard]
        self.assertEqual(shard, packet.windows(self.image, self.records))
        for window in shard:
            self.assertEqual("dependency" in window, packet.CRATE not in window["label"] and "generic" in window["label"])

    def test_the_lockfile_uses_vendored_sources_only(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
