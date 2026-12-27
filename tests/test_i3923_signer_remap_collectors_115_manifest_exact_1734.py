"""Regression: test_i3923_signer_remap_collectors_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3923_signer_remap_collectors_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/.gitignore', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/allocator/Cargo.toml', 'harness/allocator/src/lib.rs', 'harness/registry/Cargo.toml', 'harness/registry/src/lib.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/other.rs', 'harness/src/second.rs', 'offline.log', 'records.json', 'source_controls.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
