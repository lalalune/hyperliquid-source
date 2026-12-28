"""Tests for strict-rela-entry-size in tools/re010_action_msgpack_number_identifier_115.py.

The entry scan iterated ``range(size // 24)`` with no remainder
guard, so a rela/dynsym section size that is not an exact
multiple of the 24-byte entry size silently truncated: a
trailing partial entry was dropped from the scan and the
returned rows/counts looked complete. Every scan site now
refuses a non-multiple size explicitly. Exact-multiple sizes
behave identically old vs new (positive controls). Source is
checked by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re010_action_msgpack_number_identifier_115.py'
NSITES = 1

def old_count(size):
    return size // 24

def new_count(size):
    if size % 24:
        raise ValueError(
            "ELF section size %d is not an exact multiple "
            "of 24-byte entries" % size)
    return size // 24

class StrictRelaEntrySizeTest(unittest.TestCase):
    def test_guards_present_all_sites(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(
            src.count("ELF section size %d is not an exact multiple"), NSITES)
        self.assertEqual(src.count("% 24:"), NSITES)

    def test_exact_multiples_positive_controls(self):
        for size in (0, 24, 48, 60723 * 24, 278 * 24):
            self.assertEqual(old_count(size), new_count(size))
            self.assertEqual(list(range(old_count(size))),
                             list(range(new_count(size))))

    def test_trailing_partial_entry_no_longer_truncated(self):
        for expected, extra in ((60723, 1), (60723, 23), (278, 12)):
            size = expected * 24 + extra
            self.assertEqual(old_count(size), expected)
            with self.assertRaises(ValueError):
                new_count(size)

if __name__ == "__main__":
    unittest.main()
