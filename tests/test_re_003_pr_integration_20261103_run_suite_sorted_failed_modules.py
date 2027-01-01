import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-003-pr-integration-20261103/run_suite.py'
MARKERS = ["failed_modules=sorted(r['module'] for r in results if r['returncode']),"]
class DeterministicOrderTest(unittest.TestCase):
    def test_sorted_marker_present(self):
        src = TARGET.read_text(encoding="utf-8")
        for marker in MARKERS:
            self.assertIn(marker, src)
    def test_sorted_set_positive_control(self):
        # Same elements, deterministic order; duplicates still collapse.
        self.assertEqual(sorted({3, 1, 3, 2}), [1, 2, 3])
        self.assertEqual(sorted({"b", "a", "b"}), ["a", "b"])
        self.assertEqual(set(sorted({"b", "a"})), {"a", "b"})
    def test_sorted_failed_modules_positive_control(self):
        results = [{"module": "b.py", "returncode": 1},
                   {"module": "a.py", "returncode": 0},
                   {"module": "c.py", "returncode": 2}]
        self.assertEqual(
            sorted(r["module"] for r in results if r["returncode"]),
            ["b.py", "c.py"])
if __name__ == "__main__":
    unittest.main()
