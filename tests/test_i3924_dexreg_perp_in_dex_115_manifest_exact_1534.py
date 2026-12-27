"""Regression: test_i3924_dexreg_perp_in_dex_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3924_dexreg_perp_in_dex_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/l1/Cargo.toml', 'crate/l1/src/dexes.rs', 'crate/l1/src/err.rs', 'crate/l1/src/lib.rs', 'crate/l1/src/meta.rs', 'crate/l1/src/product.rs', 'crate/l1/src/resolve.rs', 'offline.log', 'records.json', 'spec.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
