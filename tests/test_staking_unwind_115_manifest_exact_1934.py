"""Regression: test_staking_unwind_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_unwind_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'capture/builds.json', 'capture/byte_sequences.sh', 'capture/capture.py', 'capture/libc_191.sh', 'capture/sitecustomize.py', 'capture/variant_b21.py', 'offline.log', 'results.tsv', 'run.py', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
