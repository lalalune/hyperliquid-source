"""Regression: test_transport_i3911_wire_signature_bincode_encoders_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_transport_i3911_wire_signature_bincode_encoders_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'link.rs', 'placed.bin', 'unlinked.bin', 'verify.py', 'wire_sig_lib.rs']", src)

if __name__ == "__main__":
    unittest.main()
