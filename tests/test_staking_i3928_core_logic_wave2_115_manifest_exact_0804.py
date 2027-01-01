"""Regression: test_staking_i3928_core_logic_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_i3928_core_logic_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'jailing_harness/Cargo.lock', 'jailing_harness/Cargo.toml', 'jailing_harness/base_stub/Cargo.toml', 'jailing_harness/base_stub/src/lib.rs', 'jailing_harness/l1_stub/Cargo.toml', 'jailing_harness/l1_stub/src/lib.rs', 'jailing_harness/main_stub/Cargo.toml', 'jailing_harness/main_stub/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
