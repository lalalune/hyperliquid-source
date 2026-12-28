"""Node #115 SmallMap comparison, binding and corruption controls."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-smallmap"
probe = runpy.run_path(str(PACKET/"replay.py"))


def flip(row, index):
    raw = bytearray.fromhex(row["body"])
    raw[index] ^= 1
    row["body"] = raw.hex()


class SmallMapFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.capture = deepcopy(self.doc)
        self.rows = {row["start"]: row for row in self.capture["rows"]}

    def rejects(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            probe["compare"](self.capture, self.image)

    def test_full_capture(self):
        summary, table = probe["compare"](self.capture, self.image)
        self.assertEqual(table, (PACKET/"results.tsv").read_text())
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(len(table.splitlines()), 7)
        self.assertEqual(len(summary["placed"]), 46)
        self.assertEqual(sum(len(p["fields"]) for p in summary["placed"].values()), 272)
        self.assertEqual(sum(map(len, probe["CALLERS"].values())), 34)
        self.assertNotIn(hex(probe["GAP"]), summary["placed"])

    def test_wrong_input(self):
        self.capture["target_sha256"] = "0"*64
        self.rejects("wrong node")

    def test_duplicate_range(self):
        self.capture["rows"].append(self.rows[probe["RANGE"]])
        self.rejects("unordered start")

    def test_user_rows_with_swapped_helper_names(self):
        user = self.rows[probe["USER"]]
        token = self.rows[probe["TOKEN"]]
        self.assertEqual(user["body"], token["body"])
        self.assertEqual(sum(x != y for x, y in zip(user["names"], token["names"], strict=True)), 7)
        user["names"] = token["names"]
        self.rejects("helper binding")

    def test_wrong_sort_threshold_and_storage_threshold(self):
        for a, (_, _, _, sort, tree) in probe["PLAN"].items():
            for offset in [sort, tree]:
                with self.subTest(start=hex(a), at=offset):
                    flip(self.rows[a], offset+3)
                    self.rejects("code differs")
                    flip(self.rows[a], offset+3)

    def test_elf_addend(self):
        self.rows[probe["RANGE"]]["addends"][0] += 1
        self.rejects("relocation type or addend")

    def test_import_substitution(self):
        names = self.rows[probe["USER"]]["names"]
        names[names.index("bcmp")] = "memcmp"
        self.rejects("GOT role")

    def test_wrong_helper_profile(self):
        self.capture["helpers"][0]["model"] = "unknown"
        self.rejects("compiler profile")

    def test_rehashed_unwind_change(self):
        row = self.rows[probe["CHANGE"]]
        row["frame"]["cfa"] += "01"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        self.rejects("frame differs")

    def test_corrupt_helper(self):
        flip(self.capture["helpers"][0], 0)
        self.rejects("code differs")

    def test_lost_row_pointer_difference(self):
        self.capture["control"]["body"] = self.rows[probe["PENDING"]]["body"]
        self.rejects("pending cleanup")

    def test_wrong_drop_copy(self):
        self.capture["local_drop"] = self.capture["short_drop"]
        self.rejects("drop variants")

    def test_forged_short_drop(self):
        flip(self.capture["short_drop"], 31)
        self.rejects("element pointer discrepancy")

    def test_false_prefix(self):
        flip(self.capture["gap"], 356)
        self.rejects("collector divergence")


if __name__ == "__main__":
    unittest.main()
