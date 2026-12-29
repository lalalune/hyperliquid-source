"""Regression: test_action_wire_i3912_eip712_struct_hashes_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_i3912_eip712_struct_hashes_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'controls.py', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'struct-hash-map.json', 'typed.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
