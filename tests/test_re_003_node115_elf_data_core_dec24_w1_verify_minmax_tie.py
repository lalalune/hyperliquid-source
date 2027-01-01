import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-003-node115-elf-data-core-dec24-w1/verify.py'
MARKER = 'min((r for r in rows if r[1] == kind), key=lambda r: (-(len(r[2]) if len(r[2]) < 4096 else 0), r[0]))'
ABSENT = 'max((r for r in rows if r[1] == kind), key=lambda r: len(r[2]) if len(r[2]) < 4096 else 0)'
class MinMaxTieTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_tie_break_positive_control(self):
        # Positive control: candidates tying on the primary key are picked
        # by input order under a partial key, but identically under a key
        # that adds the candidate identity as tie-break.
        cands = [(5, "b", bytes([2])), (5, "a", bytes([1])), (9, "z", bytes([0]))]
        self.assertNotEqual(min(cands, key=lambda c: c[0]),
                            min(list(reversed(cands)), key=lambda c: c[0]))
        key = lambda c: (c[0], c[1], c[2])
        self.assertEqual(min(cands, key=key), min(list(reversed(cands)), key=key))
        self.assertEqual(min(cands, key=key)[1], "a")
        # Equidistant nearest-pick: (abs(q-v), q) prefers the lower address.
        self.assertEqual(min([110, 90], key=lambda q: (abs(q-100), q)), 90)
        self.assertEqual(min([90, 110], key=lambda q: (abs(q-100), q)), 90)
if __name__ == "__main__":
    unittest.main()
