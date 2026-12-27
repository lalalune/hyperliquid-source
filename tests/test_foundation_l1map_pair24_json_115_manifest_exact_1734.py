"""Regression: test_foundation_l1map_pair24_json_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_l1map_pair24_json_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/containers.rs', 'harness/src/bin/containers2.rs', 'harness/src/bin/sd_only.rs', 'harness/src/bin/vg_only.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'specs.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
