"""Regression: test_node_runtime_i3927_first_party_logic_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_i3927_first_party_logic_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/error/Cargo.toml', 'harness/error/src/lib.rs', 'harness/node_err_lib/Cargo.toml', 'harness/node_err_lib/src/lib.rs', 'harness/src/main.rs', 'harness/wallet_dep/Cargo.toml', 'harness/wallet_dep/src/lib.rs', 'placed.bin', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
