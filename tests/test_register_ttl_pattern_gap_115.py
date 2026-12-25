"""TTL PatternEntry element-gap modes (shared matcher PR #3983).

The mode stored in element i governs element i+1: modes 0/1 find
the next element later (from pos+1), mode 3 requires a digit gap,
mode 4 a dotted-digit gap -- as pinned for the same matcher in
tests/test_register_encryption_builtins_115.py. The TTL model
required every element at the current position instead.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from register_ttl_objects_115 import PatternEntry  # noqa: E402


def entry(pattern, elements):
    pe = PatternEntry(pattern)
    pe.elements = elements
    return pe


class PatternGapTests(unittest.TestCase):
    def test_mode0_and_mode1_find_next_element_later(self):
        self.assertTrue(entry("A", [("b", 0), ("c", 2)]).matches("Abxc"))
        self.assertFalse(entry("A", [("b", 0), ("c", 2)]).matches("Abc"))
        self.assertTrue(entry("A", [("b", 1), ("c", 2)]).matches("Abxc"))

    def test_mode3_digit_gap(self):
        pe = entry("A", [(":", 3), ("B", 3)])
        self.assertTrue(pe.matches("A:123B4"))
        self.assertFalse(pe.matches("A:xB4"))
        self.assertFalse(pe.matches("A:123B"))

    def test_mode4_dotted_digit_gap(self):
        pe = entry("A", [(":", 4), ("B", 2)])
        self.assertTrue(pe.matches("A:1.2B"))
        self.assertFalse(pe.matches("A:1.2.3B"))
        self.assertFalse(pe.matches("A:xB"))

    def test_existing_pins_unchanged(self):
        pe = entry("TtlMergeOperator", [("://test", 2)])
        # 0x61f845c -> 0x61f8550: equal-length query with non-empty elements
        # is gated by flag (+0x48), which defaults to 1.
        self.assertTrue(pe.matches("TtlMergeOperator"))
        pe.flag = 0
        self.assertFalse(pe.matches("TtlMergeOperator"))
        self.assertTrue(pe.matches("TtlMergeOperator://test"))
        self.assertFalse(pe.matches("TtlMergeOperator://tes"))
        self.assertTrue(entry("X", [(":", 3)]).matches("X:42"))


if __name__ == "__main__":
    unittest.main()
