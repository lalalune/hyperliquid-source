"""Offline #3914 exchange vote checks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3914-exchange-vote-115"
spec = importlib.util.spec_from_file_location("exchange_vote", PKT / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ExchangeVote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.ordered, cls.control, cls.doc = [
            json.loads((PKT / name).read_bytes()) for name in ("ordered.json", "control.json", "records.json")
        ]

    def test_replay(self):
        self.assertEqual(v.report(self.target, self.ordered, self.control), self.doc)
        self.assertEqual(bytes.fromhex(self.ordered["body"]), (PKT / "add.bin").read_bytes())
        self.assertEqual(self.doc["source"] - self.doc["target"], 64)

    def test_control(self):
        with self.assertRaisesRegex(ValueError, "action control"):
            v.report(self.target, self.ordered, self.ordered)

    def test_wrong_import(self):
        bad = copy.deepcopy(self.ordered)
        next(r for r in bad["fields"] if r[-1] == "memcmp")[-1] = "memcpy"
        with self.assertRaisesRegex(ValueError, "slot role"):
            v.report(self.target, bad, self.control)

    def test_action_byte(self):
        bad = copy.deepcopy(self.ordered)
        helper, = [h for s, h in bad["helpers"].items() if s.endswith("Clone5clone")]
        helper[0] = "%02x" % (int(helper[0][:2], 16) ^ 1) + helper[0][2:]
        with self.assertRaisesRegex(ValueError, "helper count"):
            v.report(self.target, bad, self.control)

    def test_overlap(self):
        refs = self.ordered["fields"]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            v.fields(bytes.fromhex(self.ordered["body"]), refs + refs[:1])

    def test_map_helpers(self):
        rows = self.doc["candidate"]["helpers"]
        for addr, size in (("0x2dc6e60", 998), ("0x23495e0", 834)):
            self.assertTrue(rows[addr]["matches"])
            self.assertEqual(rows[addr]["source"], size)
        self.assertFalse(rows["0x2dc4330"]["matches"])

    def test_extent_only(self):
        row, = json.loads((PKT / "candidate.json").read_bytes())["windows"]
        self.assertEqual(row["comparison_mode"], "extent-mismatch")
        self.assertEqual((row["start"], row["end"]), (v.START, v.END))
        self.assertEqual(row["source"]["length"], self.doc["source"])


if __name__ == "__main__":
    unittest.main()
