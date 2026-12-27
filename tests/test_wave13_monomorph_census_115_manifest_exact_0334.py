"""Regression: test_wave13_monomorph_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_wave13_monomorph_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_w13/Cargo.toml', 'harness/bin_w13/src/main.rs', 'harness/lib_w13/Cargo.toml', 'harness/lib_w13/src/hb.rs', 'harness/lib_w13/src/imap.rs', 'harness/lib_w13/src/lib.rs', 'harness/lib_w13/src/serde_de.rs', 'harness/lib_w13/src/sys_btree.rs', 'harness/lib_w13/src/sys_once.rs', 'harness/lib_w13/src/sys_sort.rs', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
