"""Regression: rela section size must be an exact multiple of 24.

Revives closed-unmerged #76611. ``s[5] // 24`` silently truncated a
trailing partial Elf64_Rela entry, so e.g. 60723*24+23 still passed
the exact dyn count check (60723) and 278*24+1 passed plt (278).
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/node115_lu_miss_caller_2site_singlewalk.py"


class StrictRelaEntrySizeTest(unittest.TestCase):
    def test_both_rela_sites_guard_remainder(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("if s[5] % 24:"), 2)
        self.assertEqual(src.count("dyn_total = s[5] // 24"), 1)
        self.assertEqual(src.count("plt_total = s[5] // 24"), 1)

    def test_truncation_would_pass_exact_counts(self):
        self.assertEqual((60723 * 24 + 23) // 24, 60723)
        self.assertEqual((278 * 24 + 1) // 24, 278)
        self.assertTrue((60723 * 24 + 23) % 24)
        self.assertFalse((60723 * 24) % 24)


if __name__ == "__main__":
    unittest.main()
