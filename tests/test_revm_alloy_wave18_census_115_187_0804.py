"""Regression: test_revm_alloy_wave18_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_revm_alloy_wave18_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'decoder-replay.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_revm/Cargo.toml', 'harness/bin_revm/src/main.rs', 'harness/lib_revm/Cargo.toml', 'harness/lib_revm/src/lib.rs', 'licenses.json', 'metadata-replay/README.md', 'metadata-replay/after.log', 'metadata-replay/before.log', 'metadata-replay/peers.log']", src)
if __name__ == "__main__":
    unittest.main()
