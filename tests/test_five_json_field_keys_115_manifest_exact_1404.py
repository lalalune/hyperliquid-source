"""Regression: test_five_json_field_keys_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_five_json_field_keys_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/gen.py', 'harness/src/main.rs', 'keys.o.xz', 'offline.log', 'placed.bin', 'repair.py', 'windows.tsv']", src)
if __name__ == "__main__":
    unittest.main()
