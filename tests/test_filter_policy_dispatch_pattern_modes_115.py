"""Pattern-mode routing for the FilterPolicy dispatch model.

The sibling ObjectLibrary model pins the native string matcher
(0x61f8430) and per-element matcher (0x61f8280): an element's mode
governs how the next element is found and how the tail is decided.
These cases exercise modes the dispatch model previously dropped.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from filter_policy_dispatch_115 import pattern_matches  # noqa: E402


class TestPatternModes(unittest.TestCase):
    def test_signed_and_dotted_tails(self):
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:-32"))
        self.assertTrue(pattern_matches("Ratio", [(":", 4)], "Ratio:1.5"))
        self.assertTrue(pattern_matches("Ratio", [(":", 4)], "Ratio:-.5"))
        self.assertFalse(pattern_matches("Ratio", [(":", 4)], "Ratio:1.2.3"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:-"))

    def test_free_tails(self):
        self.assertTrue(pattern_matches("Name", [(":", 0)], "Name:"))
        self.assertTrue(pattern_matches("Name", [(":", 0)], "Name:anything"))
        self.assertTrue(pattern_matches("Name", [(":", 1)], "Name:anything"))
        self.assertFalse(pattern_matches("Name", [(":", 1)], "Name:"))

    def test_mode_governs_next_element_gap(self):
        # Mode 3 on ":" lets the next element follow a digit gap.
        elements = [(":", 3), ("x", 2)]
        self.assertTrue(pattern_matches("ROT13", elements, "ROT13:32x"))
        self.assertTrue(pattern_matches("ROT13", elements, "ROT13:-32x"))
        self.assertFalse(pattern_matches("ROT13", elements, "ROT13:abx"))
        # Mode 0 lets the next element occur anywhere later.
        elements = [(":", 0), ("x", 2)]
        self.assertTrue(pattern_matches("Name", elements, "Name:abcx"))
        self.assertFalse(pattern_matches("Name", elements, "Name:abc"))

    def test_empty_element_at_end_does_not_accept_overshoot(self):
        # A non-anchored empty element advances to pos + 1 even when
        # pos is the end. The final length comparison rejects it.
        for mode in (0, 1, 2, 3, 4):
            self.assertFalse(pattern_matches(
                "Name", [(":", 0), ("", mode)], "Name:"))
        self.assertTrue(pattern_matches("Name", [(":", 0), ("", 0)], "Name:x"))
        self.assertTrue(pattern_matches("Name", [(":", 2), ("", 2)], "Name:"))

    def test_empty_element_consumes_one_byte(self):
        # e-acute has two UTF-8 bytes, leaving one after the empty element.
        self.assertFalse(pattern_matches("N", [(":", 0), ("", 2)], "N:\u00e9"))
        self.assertTrue(pattern_matches("N", [(":", 0), ("", 1)], "N:\u00e9"))
        self.assertTrue(pattern_matches("N", [(":", 0), ("", 2)], "N:e"))

    def test_dotted_gap_requires_digits(self):
        elements = [(":", 4), ("x", 2)]
        for gap in ("-1.", ".5", "-.5", "2"):
            self.assertTrue(pattern_matches("N", elements, "N:" + gap + "x"))
        for gap in ("", "-", ".", "-.", "1.2.3", "+2", "\uff11"):
            self.assertFalse(pattern_matches("N", elements, "N:" + gap + "x"))

    def test_existing_ctr_and_rot13_cases(self):
        self.assertTrue(pattern_matches("CTR", [("://test", 2)], "CTR"))
        self.assertTrue(
            pattern_matches("CTR", [("://test", 2)], "CTR://test"))
        self.assertFalse(
            pattern_matches("CTR", [("://test", 2)], "CTR://other"))
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:32"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:abc"))
        self.assertFalse(
            pattern_matches("ROT13", [(":", 3)], "ROT13:\uff14\uff12"))


if __name__ == "__main__":
    unittest.main()
