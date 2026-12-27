"""Regression: test_five_record_names_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_five_record_names_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'before.tsv', 'comparison.json', 'fields.tsv', 'harness.py', 'keep.sh', 'names.tsv', 'objects/global-votes-04.o.xz', 'objects/global-votes-06.o.xz', 'objects/global-votes-16.o.xz', 'objects/global-votes-40.o.xz', 'objects/info-api-00.o.xz', 'objects/json-b-10.o.xz', 'objects/json-b-14.o.xz', 'objects/json-b-18.o.xz', 'objects/p05-second-27.o.xz', 'objects/p05-second-30.o.xz', 'objects/p05-second-38.o.xz', 'objects/p05-second-41.o.xz', 'objects/p05-second-52.o.xz', 'objects/rmp-fields-02.o.xz', 'objects/trading-state-32.o.xz', 'objects/trading-state-50.o.xz', 'objects/trading-state-52.o.xz', 'objects/trading-state-62.o.xz', 'objects/wave20-11.o.xz', 'objects/wave20-14.o.xz', 'objects/wave20-31.o.xz', 'offline.log', 'placed.bin', 'repair.py', 'waiting.tsv', 'windows.tsv']", src)

if __name__ == "__main__":
    unittest.main()
