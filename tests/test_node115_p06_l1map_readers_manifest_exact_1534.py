"""Regression: test_node115_p06_l1map_readers must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_p06_l1map_readers.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/combos.rs', 'harness/l/src/combos2.rs', 'harness/l/src/ids.rs', 'harness/l/src/l1.rs', 'harness/l/src/lib.rs', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
