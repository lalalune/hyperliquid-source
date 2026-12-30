"""Regression: test_foundation_tracker_reload_ring_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_tracker_reload_ring_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/app/Cargo.lock', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/boundary.rs', 'harness/base/src/file_mod_time_tracker.rs', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/base/src/node_files.rs', 'harness/base/src/prealloc.rs', 'harness/base/src/static_config.rs', 'harness/base/src/u.rs', 'harness/jem_shim/Cargo.toml', 'harness/jem_shim/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
