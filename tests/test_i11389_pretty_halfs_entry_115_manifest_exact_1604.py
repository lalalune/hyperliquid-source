"""Regression: test_i11389_pretty_halfs_entry_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_pretty_halfs_entry_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/levels.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/slab.rs', 'harness/src/wire.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
