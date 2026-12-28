"""Regression: test_dex_registry_book_ctor_match_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_book_ctor_match_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'check.py', 'controls.sh', 'extract.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'lsda.bin', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
