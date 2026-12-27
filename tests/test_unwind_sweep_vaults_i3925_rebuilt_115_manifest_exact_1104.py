"""Regression: test_unwind_sweep_vaults_i3925_rebuilt_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_unwind_sweep_vaults_i3925_rebuilt_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cases.json', 'components.json', 'objects.bin', 'offline.log', 'packet.py', 'records.json', 'records.jsonl', 'results.tsv']", src)

if __name__ == "__main__":
    unittest.main()
