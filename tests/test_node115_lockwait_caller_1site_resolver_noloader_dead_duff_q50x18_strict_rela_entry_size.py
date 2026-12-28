"""Tests for strict-rela-entry-size in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

The rela entry counts were computed as ``s[5] // 24`` with no
remainder guard, so a section size that is not an exact multiple
of the 24-byte Elf64_Rela entry size silently truncated: a
trailing partial entry was dropped and the exact-count checks
that follow (dyn 60723, plt 278) still passed, since e.g.
60723*24+23 truncates to 60723. Both sites now refuse a
non-multiple size explicitly. Exact-multiple sizes behave
identically old vs new (positive controls). Source is checked
by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'

def old_count(size):
    return size // 24

def new_count(size):
    if size % 24:
        raise ValueError(
            "rela section size %d is not an exact multiple "
            "of 24-byte entries" % size)
    return size // 24

class StrictRelaEntrySizeTest(unittest.TestCase):
    def test_guards_present_both_sites(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("if s[5] % 24:"), 2)
        self.assertEqual(src.count("dyn_total = s[5] // 24"), 1)
        self.assertEqual(src.count("plt_total = s[5] // 24"), 1)

    def test_exact_multiples_positive_controls(self):
        for size in (0, 24, 48, 60723 * 24, 278 * 24):
            self.assertEqual(old_count(size), new_count(size))

    def test_trailing_partial_entry_no_longer_truncated(self):
        for expected, extra in ((60723, 1), (60723, 23), (278, 12)):
            size = expected * 24 + extra
            # old: truncates to the expected count, so the
            # downstream exact-count check passes unseen
            self.assertEqual(old_count(size), expected)
            with self.assertRaises(ValueError):
                new_count(size)

if __name__ == "__main__":
    unittest.main()
