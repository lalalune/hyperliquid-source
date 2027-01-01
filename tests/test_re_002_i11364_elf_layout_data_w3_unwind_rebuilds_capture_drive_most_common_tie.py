import unittest
from collections import Counter
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/capture/drive.py'
MARKER = 'sorted(order.items(), key=lambda kv: (-kv[1], kv[0]))[:n]'
ABSENT = 'order.most_common(n)'
class MostCommonTieTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_count_tie_positive_control(self):
        # Positive control: equal counts keep first-seen order under
        # Counter.most_common, but list identically under (-count, name).
        a = Counter(["zeta", "alpha", "zeta", "alpha", "mid"])
        b = Counter(["alpha", "zeta", "alpha", "zeta", "mid"])
        self.assertNotEqual(a.most_common(), b.most_common())
        key = lambda kv: (-kv[1], kv[0])
        self.assertEqual(sorted(a.items(), key=key), sorted(b.items(), key=key))
        self.assertEqual([n for n, _ in sorted(a.items(), key=key)],
                         ["alpha", "zeta", "mid"])
if __name__ == "__main__":
    unittest.main()
