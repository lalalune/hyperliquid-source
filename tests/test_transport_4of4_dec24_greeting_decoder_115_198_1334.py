"""Regression: test_transport_4of4_dec24_greeting_decoder_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_greeting_decoder_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/codec/Cargo.toml', 'harness/codec/lib.rs', 'harness/heap/Cargo.toml', 'harness/heap/lib.rs', 'harness/main.rs', 'harness/types/Cargo.toml', 'harness/types/lib.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
