"""FDE-row selection tests for node-insert-helper-index-use-static.

The native FDE row used to be selected by searching readelf output
for the pc= range as a substring, which also matches a row whose
end address merely starts with the wanted end (extra trailing hex
digit = a different frame) and any non-FDE line carrying that text.
These tests pin whole-row matching: the exact FDE row is accepted
(positive control), lookalikes are refused.
"""
import importlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = "node_insert_helper_index_use_static"
START = 0x59429e0
END = 0x5942b3e
GOOD = ("0001a2b0 000000000000002c 0001a2c0 FDE cie=00000000 "
        "pc=00000000059429e0..0000000005942b3e")


class FdeRowTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_fde_row_accepted(self):
        self.assertTrue(self.mod._is_fde_row(GOOD, START, END))
        self.assertTrue(self.mod._is_fde_row(GOOD + "  ", START, END))

    def test_exact_row_selected_from_frames_text(self):
        text = "\n".join([
            "The section .eh_frame contains:",
            "",
            "00000000 0000000000000014 00000000 CIE "
            "\"zR\" cf=1 df=8 ra=16",
            GOOD,
            "0001a2e0 000000000000002c 0001a2f0 FDE cie=00000000 "
            "pc=0000000005942b3e..0000000005942c00",
        ])
        rows = [l for l in text.splitlines()
                if self.mod._is_fde_row(l, START, END)]
        self.assertEqual(rows, [GOOD])

    def test_end_with_extra_hex_digit_refused(self):
        # pc=...5942b3e5 is a different frame whose end merely starts
        # with the wanted end; the old substring search matched it.
        self.assertFalse(self.mod._is_fde_row(GOOD + "5", START, END))

    def test_non_fde_line_carrying_range_refused(self):
        needle = "pc=%016x..%016x" % (START, END)
        for line in ("garbage " + needle,
                     "0001a2b0 000000000000002c 0001a2c0 CIE cie=00000000 " + needle,
                     "FDE " + needle):
            with self.subTest(line=line):
                self.assertFalse(self.mod._is_fde_row(line, START, END))

    def test_wrong_range_refused(self):
        self.assertFalse(self.mod._is_fde_row(GOOD, START + 1, END))
        self.assertFalse(self.mod._is_fde_row(GOOD, START, END + 1))
        self.assertFalse(self.mod._is_fde_row(GOOD, END, START))

    def test_malformed_fields_refused(self):
        for line in (GOOD.replace("cie=00000000", "cie="),
                     GOOD.replace("cie=00000000", "cie=zzzz"),
                     GOOD.replace("0001a2b0", "nothex!!", 1),
                     GOOD + " extra",
                     GOOD.rsplit(" ", 1)[0],
                     ""):
            with self.subTest(line=line):
                self.assertFalse(self.mod._is_fde_row(line, START, END))


if __name__ == "__main__":
    unittest.main()
