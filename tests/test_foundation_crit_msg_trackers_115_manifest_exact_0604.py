"""Regression: test_foundation_crit_msg_trackers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_crit_msg_trackers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['./README.md', './base/Cargo.toml', './base/src/boundary.rs', './base/src/file_mod_time_tracker.rs', './base/src/l1_map.rs', './base/src/lib.rs', './base/src/prealloc.rs', './base/src/static_config.rs', './base/src/u.rs', './bodies.bin', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json', './sweep.py', './variants/final-no-inline-never.rs', './variants/inline-format-create-first.rs', './variants/inline-format.rs', './variants/open-layer.rs', './variants/path-helper-inline-always.rs', './variants/tuple-path.rs']", src)
if __name__ == "__main__":
    unittest.main()
