"""Regression: test_node115_external_tx_admission must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_external_tx_admission.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'controls.tsv', 'facts.tsv', 'mapped-replay.log', 'rust-controls.log', 'rust_controls.py', 'teardown.tsv', 'vectors.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
