"""Static controls for RE-001 #3906 file value selection."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-foundation-file-value"
V = runpy.run_path(str(PACKET / "verify.py"))


class FileValueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["v"]["load_image"]()
        cls.image.blob = bytearray(cls.image.blob)
        cls.rows = json.loads((PACKET / "records.json").read_bytes())["records"]
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def check_row(self, row):
        offset = row["source_offset"]
        body = self.raw[offset:offset+row["end"]-row["start"]]
        actual = V["check"](self.image, row["start"], body, row["relocations"])
        for key, value in actual.items():
            self.assertEqual(value, row[key])

    def test_complete_comparisons(self):
        V["check_data"](self.image)
        self.assertEqual([r["start"] for r in self.rows], list(V["EDGES"]))
        self.assertEqual(len(self.raw), 174 + 11 + 120)
        for row in self.rows:
            self.check_row(row)

    def corrupt(self, va, check):
        index = self.image.offset(va)
        self.image.blob[index] ^= 1
        try:
            with self.subTest(va=hex(va)), self.assertRaises(ValueError):
                check()
        finally:
            self.image.blob[index] ^= 1

    def test_each_code_byte_including_displacements(self):
        for row in self.rows:
            for va in range(row["start"], row["end"]):
                self.corrupt(va, lambda: self.check_row(row))

    def test_data(self):
        for va in [*V["TEXT"], 0x64b0c28, 0x64b0c2c]:
            self.corrupt(va, lambda: V["check_data"](self.image))

    def test_wrong_kind_addend_and_extent(self):
        first, *rest = self.rows[0]["relocations"]
        for change in (dict(kind=9), dict(addend=-3)):
            with self.assertRaisesRegex(ValueError, "relocation"):
                V["check"](self.image, V["START"], self.raw[:174], [dict(first, **change), *rest])
        with self.assertRaisesRegex(ValueError, "extent"):
            V["check"](self.image, V["START"], self.raw[:173], [first, *rest])
