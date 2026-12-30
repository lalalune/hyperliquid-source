"""Regression: test_transport_compiled_operands_3911_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_transport_compiled_operands_3911_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bind.py', 'bindings.py', 'bindings.tsv', 'harnesses.py', 'offline.log', 'open.tsv', 'verify.py']", src)
        self.assertIn("['README.md', 'executed.tsv', 'functions.tsv', 'not_counted.tsv', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
