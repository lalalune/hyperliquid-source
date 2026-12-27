"""Regression: test_staking_i3928_core_logic_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_i3928_core_logic_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'adm_logic.rs', 'adm_stubs.rs', 'bodies.bin', 'dh_logic.rs', 'dh_stubs.rs', 'profile_harness/Cargo.lock', 'profile_harness/Cargo.toml', 'profile_harness/base_stub/Cargo.toml', 'profile_harness/base_stub/src/lib.rs', 'profile_harness/l1_stub/Cargo.toml', 'profile_harness/l1_stub/src/lib.rs', 'profile_harness/main_stub/Cargo.toml', 'profile_harness/main_stub/src/main.rs', 'records.json', 'verify.py', 'wq_drain.rs']", src)
if __name__ == "__main__":
    unittest.main()
