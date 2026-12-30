"""Regression: test_audit_i3929_h2_hyper_vendor_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_h2_hyper_vendor_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/w_h1416/Cargo.lock', 'harness/w_h1416/Cargo.toml', 'harness/w_h1416/bin_h/Cargo.toml', 'harness/w_h1416/bin_h/src/main.rs', 'harness/w_h1416/lib_h/Cargo.toml', 'harness/w_h1416/lib_h/src/lib.rs', 'harness/w_h1429/Cargo.lock', 'harness/w_h1429/Cargo.toml', 'harness/w_h1429/bin_e/Cargo.toml', 'harness/w_h1429/bin_e/src/main.rs', 'harness/w_h1429/bin_ext/Cargo.toml', 'harness/w_h1429/bin_ext/src/main.rs', 'harness/w_h1429/bin_h2p/Cargo.toml', 'harness/w_h1429/bin_h2p/src/main.rs', 'harness/w_h1429/lib_e/Cargo.toml', 'harness/w_h1429/lib_e/src/lib.rs', 'harness/w_h1432/Cargo.lock', 'harness/w_h1432/Cargo.toml', 'harness/w_h1432/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
