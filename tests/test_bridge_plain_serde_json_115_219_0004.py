"""Regression: test_bridge_plain_serde_json_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_plain_serde_json_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'cases.json', 'compiled.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/types.rs', 'harness/src/users.rs', 'library.py', 'library.sha256', 'link.sh', 'offline.log', 'placed.bin', 'rebuild.py', 'records.json', 'shards.txt']", src)
if __name__ == "__main__":
    unittest.main()
