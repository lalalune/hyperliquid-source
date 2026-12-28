"""Regression: test_evm_i3918_precompile_routing_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_i3918_precompile_routing_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'offline.log', 'provider.rs', 'rebuild.py', 'records.json', 'routing.rs']", src)
if __name__ == "__main__":
    unittest.main()
