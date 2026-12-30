"""Regression: test_audit_i3929_serde_prim_vendor_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_audit_i3929_serde_prim_vendor_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/crate_gm/Cargo.toml', 'harness/crate_gm/src/main.rs', 'harness/crate_prim/Cargo.toml', 'harness/crate_prim/src/lib.rs', 'harness/crate_prim/src/main.rs', 'harness/crate_rmp/Cargo.toml', 'harness/crate_rmp/src/lib.rs', 'harness/crate_rmp/src/main.rs', 'harness/crate_w2/Cargo.toml', 'harness/crate_w2/src/lib.rs', 'harness/crate_w2/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
