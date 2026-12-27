"""Regression: test_evm_i3918_instruction_table_closure_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_evm_i3918_instruction_table_closure_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bin_bh/Cargo.toml', 'bin_bh/src/main.rs', 'bin_sd/Cargo.toml', 'bin_sd/src/main.rs', 'bodies.bin', 'records.json', 'sg.sh', 'up_bh/Cargo.toml', 'up_bh/src/lib.rs', 'up_sd/Cargo.toml', 'up_sd/src/lib.rs', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
