"""Regression: research/work-items/RE-001-options-default-init-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-options-default-init-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'base.txt', 'caller_a.txt', 'caller_c.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'main.txt', 'preset.txt', 'records.json', 'relocations.txt', 'singleton.txt', 'singleton_stub.txt', 'site-5e61cdb.txt', 'table_init.txt', 'verify.py', 'wrapper.txt']", src)
if __name__ == "__main__":
    unittest.main()
