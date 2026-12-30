"""Regression: test_transport_4of4_dec24_unwind_wave5_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_unwind_wave5_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/getters/Cargo.lock', 'harness/getters/Cargo.toml', 'harness/getters/main.rs', 'harness/sampler/Cargo.lock', 'harness/sampler/Cargo.toml', 'harness/sampler/lib.rs', 'harness/site-entry/Cargo.lock', 'harness/site-entry/Cargo.toml', 'harness/two-pass/lib.rs', 'harness/two-pass/main.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
