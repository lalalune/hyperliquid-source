"""Regression: test_node115_p06_l1map_drops_ptr must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_p06_l1map_drops_ptr.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/lib/Cargo.toml', 'crate/lib/src/lib.rs', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
