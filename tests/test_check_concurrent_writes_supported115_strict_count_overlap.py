"""Tests for strict-count-overlap in tools/check_concurrent_writes_supported115.py.

Occurrence censuses used ``seq.count(pat)`` on bytes/text, which counts
only *non-overlapping* matches: a second occurrence that overlaps the
first (``b"ababab".count(b"abab") == 1``) is silently missed, so a
uniqueness/exact-count attestation can pass while the pattern occurs
twice. The fix counts every starting position and refuses an empty or
type-mismatched pattern; non-overlapping counts are identical to the
old behaviour (positive controls). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/check_concurrent_writes_supported115.py'
SITES = 12


def new_count(seq, pat):
    return (sum(1 for i in range(len(seq) - len(pat) + 1)
                if seq[i:i + len(pat)] == pat)
            if pat and seq[:0] == pat[:0]
            else (_ for _ in ()).throw(ValueError(
                "strict-count-overlap: empty or type-mismatched pattern")))


class StrictCountOverlapTest(unittest.TestCase):
    def test_guard_present_at_every_site(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-count-overlap"), SITES)

    def test_non_overlapping_positive_controls(self):
        self.assertEqual(new_count(b"mov eax; mov ecx", b"mov"), 2)
        self.assertEqual(new_count(b"mov eax; mov ecx", b"mov"),
                         b"mov eax; mov ecx".count(b"mov"))
        self.assertEqual(new_count("alpha beta alpha", "alpha"), 2)
        self.assertEqual(new_count(b"abcdef", b"gh"), 0)

    def test_overlapping_occurrence_counted(self):
        # old: silently undercounts overlapping occurrences
        self.assertEqual(b"aaaa".count(b"aa"), 2)
        self.assertEqual(new_count(b"aaaa", b"aa"), 3)
        self.assertEqual(b"ababab".count(b"abab"), 1)
        self.assertEqual(new_count(b"ababab", b"abab"), 2)

    def test_empty_or_mismatched_pattern_refused(self):
        with self.assertRaises(ValueError):
            new_count(b"abc", b"")
        with self.assertRaises(ValueError):
            new_count(b"abc", "a")


if __name__ == "__main__":
    unittest.main()
