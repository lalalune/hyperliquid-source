"""Regression: test_abci_i3923_l1map_serializers_wave2_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_abci_i3923_l1map_serializers_wave2_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'l1map_serializers.rs', 'records.json', 'targets.json', 'verify.py', 'offline.log', 'rule_h_dups.py', 'rule-h-dups.json'}", src)

if __name__ == "__main__":
    unittest.main()
