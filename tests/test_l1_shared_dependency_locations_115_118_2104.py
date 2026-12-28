"""Regression: test_l1_shared_dependency_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_dependency_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/hl/z_vendor/indexmap/src/map/core/entry.rs', 'probe-src/hl/z_vendor/rmp-serde/src/encode.rs', 'probe-src/l1deploc/Cargo.toml', 'probe-src/l1deploc/src/lib.rs', 'probe-src/rs/library/alloc/src/collections/btree/navigate.rs', 'probe-src/rs/library/alloc/src/collections/vec_deque/mod.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
