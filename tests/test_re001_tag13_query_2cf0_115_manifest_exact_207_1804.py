"""Regression: research/work-items/RE-001-tag13-query-2cf0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-tag13-query-2cf0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bitset.txt', 'callers.tsv', 'census.py', 'cleanup_shared.txt', 'export_excerpts.py', 'frame_deliver.txt', 'framer.txt', 'frames.txt', 'gate.txt', 'jump_table.tsv', 'limit_check.txt', 'mismatch.txt', 'mismatch_cleanup.txt', 'records.json', 'relocations.txt', 'site-5d79107.txt', 'site-61b456a.txt', 'site-61b4739.txt', 'tag13.txt', 'varint.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
