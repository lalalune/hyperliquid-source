"""Regression: test_l1_shared_agent_json_serialize_partial_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_agent_json_serialize_partial_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/util/Cargo.toml', 'harness/util/src/lib.rs', 'link-fields/README.md', 'link-fields/offline.log', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
