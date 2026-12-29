"""Regression: test_storage_4of4_dec24_unwind_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_4of4_dec24_unwind_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/archive/Cargo.lock', 'harness/archive/Cargo.toml', 'harness/frames/Cargo.lock', 'harness/frames/Cargo.toml', 'harness/frames/src/main.rs', 'harness/hub-owner/Cargo.lock', 'harness/join-error/Cargo.lock', 'harness/join-error/Cargo.toml', 'harness/keys/Cargo.lock', 'harness/keys/Cargo.toml', 'harness/logic/Cargo.lock', 'harness/logic/Cargo.toml', 'harness/logic/app/Cargo.toml', 'harness/logic/base_crate/Cargo.toml', 'harness/logic/logic/Cargo.toml', 'harness/prefix/Cargo.lock', 'harness/prefix/Cargo.toml', 'harness/tables/Cargo.lock', 'harness/tables/Cargo.toml', 'harness/tables/src/main.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
