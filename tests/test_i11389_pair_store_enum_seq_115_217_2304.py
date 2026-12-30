"""Regression: test_i11389_pair_store_enum_seq_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_pair_store_enum_seq_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/common.rs', 'harness/compact.rs', 'harness/hl_i11389_role/Cargo.toml', 'harness/hl_i11389_role/src/lib.rs', 'harness/hl_i3929_psj_c/Cargo.toml', 'harness/hl_i3929_psj_c/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
