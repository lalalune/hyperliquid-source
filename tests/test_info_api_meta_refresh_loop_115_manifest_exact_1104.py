"""Regression: test_info_api_meta_refresh_loop_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_info_api_meta_refresh_loop_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/info_server/Cargo.toml', 'harness/info_server/src/abci_state_info_handler.rs', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/myinner/Cargo.toml', 'harness/myinner/src/lib.rs', 'offline.log', 'reproduce.sh', 'variants.py']", src)

if __name__ == "__main__":
    unittest.main()
