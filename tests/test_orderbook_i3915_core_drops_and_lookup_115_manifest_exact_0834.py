"""Regression: test_orderbook_i3915_core_drops_and_lookup_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_orderbook_i3915_core_drops_and_lookup_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'jem_drops/Cargo.lock', 'jem_drops/Cargo.toml', 'jem_drops/src/bin_a.rs', 'jem_drops/src/bin_b.rs', 'offline.log', 'rebuild.py', 'records.json', 'spot_lookup.rs', 'stubs.rs'}", src)

if __name__ == "__main__":
    unittest.main()
