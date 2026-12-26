"""Regression: test_rmp_write_sint_4e386d0_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_rmp_write_sint_4e386d0_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/users/Cargo.toml', 'harness/users/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh'}", src)

if __name__ == "__main__":
    unittest.main()
