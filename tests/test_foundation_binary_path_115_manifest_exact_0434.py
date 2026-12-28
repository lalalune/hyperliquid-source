"""Regression: test_foundation_binary_path_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_binary_path_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cgu_sensitivity.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/awsb/Cargo.toml', 'harness/awsb/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/global_constants/Cargo.toml', 'harness/global_constants/src/aws_name.rs', 'harness/global_constants/src/chain.rs', 'harness/global_constants/src/lib.rs', 'harness/global_constants/src/static_config.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
