"""Regression: research/work-items/RE-001-record-insert-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-record-insert-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'canonical.txt', 'census.py', 'export_excerpts.py', 'frames.txt', 'hash32.txt', 'hash_resolve.txt', 'key_validate.txt', 'main.txt', 'map_find_or_insert.txt', 'once_helper.txt', 'once_pred.txt', 'record_move.txt', 'records.json', 'release.txt', 'relocations.txt', 'resolver.txt', 'status_builder.txt', 'varint_encode.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
