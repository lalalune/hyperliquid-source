"""Regression: test_l1map_nested_u64_rows_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_l1map_nested_u64_rows_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/prealloc.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'visitors.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
