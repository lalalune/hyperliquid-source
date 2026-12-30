"""Regression: test_i3912_hip3_sub_deployer_rmp_45a09f0_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3912_hip3_sub_deployer_rmp_45a09f0_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'build.sh', 'driver.rs', 'offline.log', 'rebuild-linux.log', 'record.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
