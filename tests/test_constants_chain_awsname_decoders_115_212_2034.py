"""Regression: test_constants_chain_awsname_decoders_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_constants_chain_awsname_decoders_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/alloc_dep/Cargo.toml', 'harness/alloc_dep/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/gc/Cargo.toml', 'harness/gc/src/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
