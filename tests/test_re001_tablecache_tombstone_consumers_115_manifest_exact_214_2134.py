"""Regression: research/work-items/RE-001-tablecache-tombstone-consumers-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-tablecache-tombstone-consumers-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'dispatch.tsv', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'get_cleanup.txt', 'get_tail_marker.txt', 'iterator_gate.txt', 'max_covering_seqnum.txt', 'null_stub.txt', 'records.json', 'relocations.txt', 'tablecache_get.txt', 'update_seqnums.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
