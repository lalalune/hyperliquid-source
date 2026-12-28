"""Regression: test_evm_rpc_i3922_serde_json_f64_raw_equal_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_serde_json_f64_raw_equal_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'comparison.json', 'placed.bin', 'src/main.rs', 'unlinked.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
