"""Recheck fallback scratch sort edges, unmodified compiler excerpts and controls."""
import copy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-008-node115-consensus-high-proposer-scratch"


class Scratch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / "verify.py"))
        cls.row = json.loads((PACKET / "records.json").read_text())["records"][0]
        cls.src = (PACKET / "bodies.bin").read_bytes()
        cls.four = (PACKET / "sort4.bin").read_bytes()
        cls.node = cls.api["Image"](cls.api["NODE"])

    def test_scratch(self):
        self.api["check_target"](self.node, self.row, self.src, self.four)

    def test_wrong_kind_and_callee(self):
        for i in range(len(self.row["relocations"])):
            for field, value in (("kind", 2), ("callee", "other")):
                row = copy.deepcopy(self.row)
                row["relocations"][i][field] = value
                with self.subTest(field=field, index=i), self.assertRaises(ValueError):
                    self.api["compare"](row, self.src, bytes.fromhex(row["target_hex"]))

    def test_wrong_four_row_and_unwind_destinations(self):
        for name in ("sort4_stable", "_Unwind_Resume", "memcpy", "memcmp"):
            row = copy.deepcopy(self.row)
            row["source_dest"][name] += 16
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.api["compare"](row, self.src, bytes.fromhex(row["target_hex"]))
        for offset in (0, 46, 187, 443):
            altered = bytearray(self.four)
            altered[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.api["verify_four"](self.node, self.row, altered)
