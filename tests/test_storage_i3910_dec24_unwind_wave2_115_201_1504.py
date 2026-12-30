"""Regression: test_storage_i3910_dec24_unwind_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_dec24_unwind_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/blake3/Cargo.toml', 'harness/blake3/build.rs', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/main.rs', 'harness/snapshot/Cargo.lock', 'harness/snapshot/Cargo.toml', 'harness/snapshot/db-router/Cargo.toml', 'harness/snapshot/dir-lifetime/Cargo.toml', 'offline.log', 'records.json', 'results.tsv', 'sources.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
