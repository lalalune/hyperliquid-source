"""Regression: research/work-items/RE-001-field-accessors-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-field-accessors-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'main.txt', 'records.json', 'relocations.txt', 'site-get18-3c20.txt', 'site-get18-95e21.txt', 'site-get18-ecdd.txt', 'site-getter-96156.txt', 'site-getter-97841.txt', 'site-getter-9ab06.txt', 'site-recordfill.txt', 'site-shared.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
