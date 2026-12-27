"""Regression: test_dex_registry_deployer_label_st1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_deployer_label_st1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/support/Cargo.toml', 'harness/support/src/lib.rs', 'negatives.py', 'objects.py', 'offline.log', 'records.json', 'register.py', 'targets.json', 'verify.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
