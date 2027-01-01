"""Regression: test_evm_i3918_tx_type_ser_5b5de10_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_i3918_tx_type_ser_5b5de10_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'jem/Cargo.toml', 'records.json', 'src/lib.rs', 'src/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
