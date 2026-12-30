"""Regression: test_transport_4of4_dec24_unwind_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_unwind_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'accept/Cargo.lock', 'accept/Cargo.toml', 'closure.py', 'connect/Cargo.lock', 'connect/Cargo.toml', 'offline.log', 'records.json', 'request-inlined/Cargo.lock', 'request-inlined/Cargo.toml', 'request-polls/Cargo.lock', 'request-polls/Cargo.toml', 'results.tsv', 'stubs/lz4_flex/Cargo.toml', 'stubs/lz4_flex/src/lib.rs', 'stubs/windows-link/Cargo.toml', 'stubs/windows-link/src/lib.rs', 'stubs/windows-sys/Cargo.toml', 'stubs/windows-sys/src/lib.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
