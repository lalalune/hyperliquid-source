"""FDE-row parsing tests for timeout-cache-object-static.

The native FDE range used to be read with an unanchored pc= regex
search, which accepts rows whose offset/length/id/cie fields are
garbage and non-FDE text carrying a pc= range. These tests pin
whole-row parsing: the exact FDE row parses (positive control),
lookalikes return None.
"""
import importlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = "timeout_cache_object_static"
GOOD = ("0001a2b0 000000000000002c 0001a2c0 FDE cie=00000000 "
        "pc=00000000059429e0..0000000005942b3e")


class FdeRangeTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def test_exact_fde_row_parses(self):
        self.assertEqual(self.mod._fde_range(GOOD),
                         (0x59429e0, 0x5942b3e))
        self.assertEqual(self.mod._fde_range(GOOD + "  "),
                         (0x59429e0, 0x5942b3e))

    def test_exact_row_selected_from_frames_text(self):
        text = "\n".join([
            "The section .eh_frame contains:", "",
            "00000000 0000000000000014 00000000 CIE \"zR\" cf=1",
            GOOD,
            "0001a2e0 000000000000002c 0001a2f0 FDE cie=00000000 "
            "pc=0000000005942b3e..0000000005942c00",
        ])
        ranges = [self.mod._fde_range(l) for l in text.splitlines()]
        self.assertEqual([r for r in ranges if r],
                         [(0x59429e0, 0x5942b3e),
                          (0x5942b3e, 0x5942c00)])

    def test_non_fde_text_carrying_range_refused(self):
        for line in ("garbage pc=00000000059429e0..0000000005942b3e",
                     GOOD.replace(" FDE ", " CIE "),
                     "x FDE pc=00000000059429e0..0000000005942b3e"):
            with self.subTest(line=line):
                self.assertIsNone(self.mod._fde_range(line))

    def test_malformed_fields_refused(self):
        for line in (GOOD.replace("cie=00000000", "cie="),
                     GOOD.replace("cie=00000000", "cie=zzzz"),
                     GOOD.replace("0001a2b0", "nothex!!", 1),
                     GOOD + " extra",
                     GOOD.rsplit(" ", 1)[0],
                     GOOD.replace("..", "."),
                     ""):
            with self.subTest(line=line):
                self.assertIsNone(self.mod._fde_range(line))

    def test_embedded_pc_token_refused(self):
        self.assertIsNone(self.mod._fde_range(
            GOOD.replace(" pc=", " xpc=")))
        self.assertIsNone(self.mod._fde_range(GOOD + "5x"))

    def test_range_values_are_exact(self):
        row = GOOD.replace("59429e0", "59429e1")
        self.assertEqual(self.mod._fde_range(row),
                         (0x59429e1, 0x5942b3e))


if __name__ == "__main__":
    unittest.main()
