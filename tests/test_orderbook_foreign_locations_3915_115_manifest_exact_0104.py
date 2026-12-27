"""Regression: test_orderbook_foreign_locations_3915_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_foreign_locations_3915_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/hashbrown-0.15.2/src/raw/mod.rs', 'probe-src/hl/z_vendor/indexmap/src/map.rs', 'probe-src/hl/z_vendor/itoa/src/lib.rs', 'probe-src/hl/z_vendor/rmp-serde/src/encode.rs', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/dex_registry/clearinghouses.rs', 'probe-src/l1/src/dex_registry/perp_dex.rs', 'probe-src/l1/src/lib.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
