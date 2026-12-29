"""Regression: test_i3912_latest_rate_value_writer must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3912_latest_rate_value_writer.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/base_l1map/Cargo.toml', 'harness/base_l1map/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
