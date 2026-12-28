"""Regression: test_orderbook_i3915_expected_vtables_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_i3915_expected_vtables_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/hash128/Cargo.toml', 'crate/hash128/src/lib.rs', 'crate/src/main.rs', 'leascan.log', 'leascan.py', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'vtables.bin', 'vtables.py']", src)
if __name__ == "__main__":
    unittest.main()
