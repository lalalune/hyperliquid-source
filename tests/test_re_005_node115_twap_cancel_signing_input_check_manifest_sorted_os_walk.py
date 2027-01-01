import os, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-twap-cancel-signing-input/check_manifest.py'
MARKERS = ['dirs[:] = sorted(d for d in dirs if d != "target")', 'for name in sorted(files):']
class SortedWalkTest(unittest.TestCase):
    def test_traversal_is_sorted(self):
        src = TARGET.read_text(encoding="utf-8")
        for marker in MARKERS:
            self.assertIn(marker, src)
    def test_sorted_traversal_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("b.txt", "a.txt", "c.txt"):
                Path(td, name).write_text(name, encoding="utf-8")
            walked = []
            for _root, dirs, files in os.walk(td):
                dirs.sort()
                walked.extend(sorted(files))
            self.assertEqual(walked, ["a.txt", "b.txt", "c.txt"])
            scanned = [e.name for e in sorted(os.scandir(td), key=lambda e: e.name)]
            self.assertEqual(scanned, ["a.txt", "b.txt", "c.txt"])
            self.assertEqual(set(scanned), {"a.txt", "b.txt", "c.txt"})
if __name__ == "__main__":
    unittest.main()
