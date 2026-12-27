"""Regression: test_node115_p05_reply_niche_drops must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_p05_reply_niche_drops.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['./README.md', './bindings.json', './offline.log', './probe/Cargo.lock', './probe/Cargo.toml', './probe/base/Cargo.toml', './probe/base/src/lib.rs', './probe/exch/Cargo.toml', './probe/exch/src/lib.rs', './rebuilt.hex', './verify.py']", src)

if __name__ == "__main__":
    unittest.main()
