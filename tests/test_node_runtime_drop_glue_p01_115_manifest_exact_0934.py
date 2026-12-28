"""Regression: test_node_runtime_drop_glue_p01_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_drop_glue_p01_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/dep/Cargo.toml', 'harness/dep/src/lib.rs', 'harness/nr/Cargo.toml', 'harness/nr/src/b31.rs', 'harness/nr/src/base.rs', 'harness/nr/src/c137.rs', 'harness/nr/src/c33.rs', 'harness/nr/src/d36.rs', 'harness/nr/src/e42.rs', 'harness/nr/src/f62.rs', 'harness/nr/src/k109.rs', 'harness/nr/src/lib.rs', 'harness/nr/src/o187.rs', 'harness/nr/src/q193.rs', 'harness/nr/src/r291.rs', 'harness/nr/src/r291b.rs', 'harness/nr/src/tags.rs', 'harness/one/Cargo.toml', 'harness/one/src/i102.rs', 'harness/one/src/lib.rs', 'harness/one/src/p188.rs', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
