"""Regression: test_audit_i8597_sysroot_btree_fromiter_census_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_audit_i8597_sysroot_btree_fromiter_census_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'offline.log', 'harness/bt_big.rs', 'harness/jem_abi.rs', 'harness/main.rs'}", src)

if __name__ == "__main__":
    unittest.main()
