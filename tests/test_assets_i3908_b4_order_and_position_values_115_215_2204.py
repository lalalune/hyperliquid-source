"""Regression: test_assets_i3908_b4_order_and_position_values_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_i3908_b4_order_and_position_values_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/asset/mod.rs', 'harness/l1/src/asset/pdi.rs', 'harness/l1/src/assets.rs', 'harness/l1/src/book.rs', 'harness/l1/src/closing.rs', 'harness/l1/src/err.rs', 'harness/l1/src/gate.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/outcome.rs', 'harness/l1/src/perm.rs', 'harness/l1/src/perp_meta.rs', 'harness/l1/src/qty.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/trigger.rs', 'harness/l1/src/volume.rs', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
