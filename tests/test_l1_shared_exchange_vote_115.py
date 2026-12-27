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
        bad = copy.deepcopy(self.ordered)
        bad["nested"]["comparator"] = self.control["nested"]["comparator"]
        with self.assertRaisesRegex(ValueError, "action control"):
            v.report(self.target, self.ordered, bad)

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

    def test_comparator_mutation(self):
        bad = copy.deepcopy(self.ordered)
        helper = bad["nested"]["comparator"]
        helper[0] = "%02x" % (int(helper[0][:2], 16) ^ 1) + helper[0][2:]
        with self.assertRaisesRegex(ValueError, "ordering control"):
            v.report(self.target, bad, self.control)

    def test_disagreeing_search(self):
        bad = copy.deepcopy(self.ordered)
        bad["nested"]["entry_search"][1][0][0] += 1
        with self.assertRaisesRegex(ValueError, "distinct search"):
            v.report(self.target, bad, self.control)

    def test_wrong_quorum_role(self):
        bad = copy.deepcopy(self.ordered)
        rule, = [ref for _, refs in bad["helpers"].values() for ref in refs if ref[3] == "sets_has_quorum"]
        rule[3] = "another_rule"
        with self.assertRaisesRegex(ValueError, "quorum rules"):
            v.report(self.target, bad, self.control)

    def test_inner_drop(self):
        bad = copy.deepcopy(self.ordered)
        inner = bad["nested"]["validator_drop"]
        inner[0] = "%02x" % (int(inner[0][:2], 16) ^ 1) + inner[0][2:]
        with self.assertRaisesRegex(ValueError, "inner drop"):
            v.report(self.target, bad, self.control)

    def test_outer_drop_edge(self):
        bad = copy.deepcopy(self.ordered)
        jump, = [r for _, refs in bad["helpers"].values() for r in refs
                 if r[0] == 562 and "21ValidatorL1VoteAction" in r[3]]
        jump[3] = "wrong"
        with self.assertRaisesRegex(ValueError, "validator drop relocation"):
            v.report(self.target, bad, self.control)

    def test_support_calls(self):
        bad = copy.deepcopy(self.ordered)
        slots, = [refs for raw, refs in bad["helpers"].values() if len(raw) == 830]
        left, right = [ref for ref in slots if ref[1] == 4]
        left[3], right[3] = right[3], left[3]
        with self.assertRaisesRegex(ValueError, "support role"):
            v.report(self.target, bad, self.control)

    def test_extent_only(self):
        row, = json.loads((PKT / "candidate.json").read_bytes())["windows"]
        self.assertEqual(row["comparison_mode"], "extent-mismatch")
        self.assertEqual((row["start"], row["end"]), (v.START, v.END))
        self.assertEqual(row["source"]["length"], self.doc["source"])


if __name__ == "__main__":
    unittest.main()
