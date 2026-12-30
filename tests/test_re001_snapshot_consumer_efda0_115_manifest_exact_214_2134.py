"""Regression: research/work-items/RE-001-snapshot-consumer-efda0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-snapshot-consumer-efda0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'cleanup.txt', 'elapsed.txt', 'export_excerpts.py', 'fmt.txt', 'frames.txt', 'initializer.txt', 'initializer_cleanup.txt', 'main.txt', 'records.json', 'relocations.txt', 'site-5ef0558.txt', 'site-5ef7aad.txt', 'string_fini.txt', 'string_init.txt', 'verify.py', 'walker.txt']", src)
if __name__ == "__main__":
    unittest.main()
