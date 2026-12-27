"""Regression: test_node115_p01_anyhow_hyper_error_drop must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_p01_anyhow_hyper_error_drop.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'overlay/Cargo.lock', 'overlay/Cargo.toml', 'overlay/src/lib.rs', 'overlay/src/main.rs', 'pack.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
