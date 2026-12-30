"""Regression: research/work-items/RE-001-block-handle-codec-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-block-handle-codec-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'decode.txt', 'encode_buf.txt', 'encode_str.txt', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'twin_encode_str.txt', 'varint64.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
