"""Regression: test_order_core_clone_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_order_core_clone_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bin/Cargo.toml', 'bin/src/main.rs', 'build.sh', 'clones/Cargo.toml', 'clones/src/lib.rs', 'controls.py', 'match.json', 'match.py', 'offline.log', 'order/Cargo.toml', 'order/src/lib.rs', 'rebuilt.bin']", src)
if __name__ == "__main__":
    unittest.main()
