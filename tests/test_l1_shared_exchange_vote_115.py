"""Offline #3914 exchange vote checks."""
import copy
import importlib.util
import json
import runpy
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

    def test_typed_helpers(self):
        typed = runpy.run_path(str(PKT / "typed.py"))
        names = typed["primary"](self.target)
        rows = json.loads((PKT / "typed.json").read_bytes())
        for addr, row in zip(typed["TARGETS"], rows, strict=True):
            def compare(item):
                typed["check"](self.target, names, addr, item)

            compare(row)
            with self.subTest(address=hex(addr)):
                with self.assertRaisesRegex(ValueError, "type"):
                    compare(dict(row, name=row["name"].replace("6Digest", "6OtherX")))
                with self.assertRaisesRegex(ValueError, "fixed bytes"):
                    compare(dict(row, body="%02x" % (int(row["body"][:2], 16) ^ 1) + row["body"][2:]))
                with self.assertRaisesRegex(ValueError, "unwind"):
                    compare(dict(row, unwind=dict(row["unwind"], cfa="ff")))
                bad = copy.deepcopy(row)
                bad["fields"][0][0] += 1
                with self.assertRaisesRegex(ValueError, "relocation|fixed bytes|instruction field"):
                    compare(bad)
                bad = copy.deepcopy(row)
                if addr in typed["STEPS"]:
                    first, second = bad["fields"][::2]
                    first[3], second[3] = second[3], first[3]
                    with self.assertRaisesRegex(ValueError, "navigation location"):
                        compare(bad)
                else:
                    marker = next(name for _, kind, _, name in bad["fields"] if kind == 2)
                    bad["data"][marker] = "wrong message"
                    with self.assertRaisesRegex(ValueError, "bounds"):
                        compare(bad)

    def test_variant_paths(self):
        order = runpy.run_path(str(PKT / "order.py"))
        audit = order["audit"]
        self.assertEqual(audit(self.target, self.ordered), (PKT / "order.tsv").read_text())
        bad = copy.deepcopy(self.ordered)
        calls = [f for f in bad["nested"]["comparator"][1] if f[1] == 4]
        calls[0][3] = "wrong_compare"
        with self.assertRaisesRegex(ValueError, "variant comparisons"):
            audit(self.target, bad)

    def test_changed_vote_tables(self):
        order = runpy.run_path(str(PKT / "order.py"))
        # Alter a single PC-relative table word in each of the four dispatchers.
        image = copy.copy(self.target)
        image.data = bytearray(image.data)
        for addr, error in ((0x7d73ac, "writer slots"), (0x5cd47c, "compiled table"),
                            (0x5ee50c, "compiled table"), (0x935244, "compiled table")):
            at = image._offset(".rodata", addr)
            image.data[at] ^= 1
            with self.subTest(table=hex(addr)), self.assertRaisesRegex(ValueError, error):
                order["audit"](image, self.ordered)
            image.data[at] ^= 1

    def test_extent_only(self):
        row, = json.loads((PKT / "candidate.json").read_bytes())["windows"]
        self.assertEqual(row["comparison_mode"], "extent-mismatch")
        self.assertEqual((row["start"], row["end"]), (v.START, v.END))
        self.assertEqual(row["source"]["length"], self.doc["source"])


if __name__ == "__main__":
    unittest.main()
