"""Regression: test_storage_i3910_reference_fixes_wave3_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_reference_fixes_wave3_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'comparison.json', 'harness/route-release/Cargo.lock', 'harness/route-release/Cargo.toml', 'harness/route-release/src/lib.rs', 'harness/route-release/src/main.rs', 'harness/shared-callees/Cargo.lock', 'harness/shared-callees/Cargo.toml', 'harness/shared-callees/main.rs', 'harness/snapshot-drops/drops.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
