"""Regression: test_bridge_i3917_abi_and_state_serialize_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_abi_and_state_serialize_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness_abi/Cargo.lock', 'harness_abi/Cargo.toml', 'harness_abi/src/main.rs', 'harness_state/Cargo.lock', 'harness_state/Cargo.toml', 'harness_state/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
