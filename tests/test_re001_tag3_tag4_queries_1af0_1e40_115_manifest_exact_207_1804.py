"""Regression: research/work-items/RE-001-tag3-tag4-queries-1af0-1e40-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-tag3-tag4-queries-1af0-1e40-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bitset.txt', 'callers.tsv', 'census.py', 'cleanup_tag3.txt', 'cleanup_tag4.txt', 'export_excerpts.py', 'frame_deliver.txt', 'framer.txt', 'frames.txt', 'gate.txt', 'jump_table.tsv', 'limit_check.txt', 'records.json', 'relocations.txt', 'site-5d61261.txt', 'site-5e706b9.txt', 'site-5e7cd24.txt', 'site-5e8f565.txt', 'site-5e8f5a4.txt', 'site-5e90e06.txt', 'site-5e90e42.txt', 'site-5e922ca.txt', 'site-5e92ebe.txt', 'site-5e92efa.txt', 'tag3.txt', 'tag4.txt', 'varint.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
