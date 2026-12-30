"""Regression: test_assets_i3908_b10_cap_count_scan_and_amount_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_i3908_b10_cap_count_scan_and_amount_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/asset/mod.rs', 'harness/l1/src/asset/pdi.rs', 'harness/l1/src/cap.rs', 'harness/l1/src/count.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/perp_meta.rs', 'harness/l1/src/qtys/impl_sz.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/scan.rs', 'harness/l1/src/smallmap.rs', 'harness/l1/src/spot_value.rs', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
