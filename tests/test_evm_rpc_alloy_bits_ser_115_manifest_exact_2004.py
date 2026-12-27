"""Regression: test_evm_rpc_alloy_bits_ser_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_alloy_bits_ser_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'const-hex-LICENSE-APACHE', 'const-hex-LICENSE-MIT', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'register.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
