"""Regression: test_seqmap_cautious_readers_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_seqmap_cautious_readers_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'both.patch', 'build.sh', 'builds.tsv', 'census.json', 'census.py', 'offline.log', 'rmp.patch', 'windows.tsv'}", src)

if __name__ == "__main__":
    unittest.main()
