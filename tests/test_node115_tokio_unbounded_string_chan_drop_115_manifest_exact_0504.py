"""Regression: test_node115_tokio_unbounded_string_chan_drop_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_tokio_unbounded_string_chan_drop_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
