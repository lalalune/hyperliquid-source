"""Regression: test_rpc_invalid_tx_error_display_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rpc_invalid_tx_error_display_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bindings.py', 'build.sh', 'check.py', 'control.sh', 'offline.log', 'rebuilt.bin', 'records.json', 'revert/Cargo.toml', 'revert/src/lib.rs', 'src/lib.rs', 'src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
