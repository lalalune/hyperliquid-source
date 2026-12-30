"""Regression: research/work-items/RE-001-record-write-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-record-write-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'branches.log', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'hash_bucket.txt', 'key_build.txt', 'key_len.txt', 'main.txt', 'once_helper.txt', 'once_predicate.txt', 'protection_validate.txt', 'record_insert.txt', 'record_move.txt', 'records.json', 'relocations.txt', 'rwlock_unlock.txt', 'rwlock_wrlock.txt', 'value_resolve.txt', 'varint_decode.txt', 'varint_encode.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
