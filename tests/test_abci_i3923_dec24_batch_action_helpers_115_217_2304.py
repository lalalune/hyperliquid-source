"""Regression: test_abci_i3923_dec24_batch_action_helpers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_abci_i3923_dec24_batch_action_helpers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/batch/Cargo.toml', 'probe/batch/lib.rs', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
