import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-p05-pending-removals-json"
spec = importlib.util.spec_from_file_location("p05_pending_removals_json", PACKET / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class PendingRemovalsJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "compare.json").read_text())

    def test_node115_side(self):
        node, insns = compare.node_side()
        self.assertEqual(node, self.rec["node115"])
        self.assertEqual(node["caller_site"], ["0x1dd1300"])
        for c in compare.CALLEES:
            self.assertIn(f"{c:#x}", node["direct_calls"])

    def test_recorded_diff_is_partial(self):
        self.assertEqual(self.rec["node115_size"], 1730)
        self.assertEqual(self.rec["compiled"]["size"], 1704)
        self.assertLess(self.rec["ratio"], 1.0)
        ops = [h["op"] for h in self.rec["hunks"]]
        self.assertEqual(ops, ["insert", "insert", "delete"])
        moved = [x for h in self.rec["hunks"] for x in h["ours"] + h["node115"]]
        self.assertTrue(all(x.startswith(("movups", "movaps")) for x in moved))

    def test_no_window_registered(self):
        root = PACKET.parents[2]
        for f in sorted((root / "research/byte-windows").glob("*.json")):
            self.assertNotIn("node115-p05-pending-removals-json", f.read_text())


if __name__ == "__main__":
    unittest.main()
