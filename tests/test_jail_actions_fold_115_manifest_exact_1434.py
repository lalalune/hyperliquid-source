"""Regression: test_jail_actions_fold_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_jail_actions_fold_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/jem/src/lib.rs', 'harness/src/jail.rs', 'harness/src/main.rs', 'harness/up/Cargo.toml', 'harness/up/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
