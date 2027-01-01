import unittest
from collections import Counter
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/capture/drive.py'
MARKERS = ['for packet, k in sorted(order.items(), key=lambda kv: (-kv[1], kv[0]))[:n]:']
class DeterministicOrderTest(unittest.TestCase):
    def test_sorted_marker_present(self):
        src = TARGET.read_text(encoding="utf-8")
        for marker in MARKERS:
            self.assertIn(marker, src)
    def test_most_common_tie_break_positive_control(self):
        counts = Counter({"b": 2, "a": 2, "c": 1})
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        self.assertEqual(ranked, [("a", 2), ("b", 2), ("c", 1)])
        self.assertEqual(ranked[:2], [("a", 2), ("b", 2)])
        self.assertEqual(dict(ranked), dict(counts))
    def test_sorted_set_difference_positive_control(self):
        self.assertEqual(sorted({"b", "a", "c"} - {"c"}), ["a", "b"])
        self.assertEqual(sorted({"b", "a"}), ["a", "b"])
        self.assertEqual(set(sorted({"b", "a"})), {"a", "b"})
if __name__ == "__main__":
    unittest.main()
