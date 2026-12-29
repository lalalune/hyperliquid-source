"""Regression: test_node_runtime_crash_height_drain_match_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_crash_height_drain_match_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/ext/Cargo.toml', 'probe/ext/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/main.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
