"""Regression: test_logdata_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_logdata_rmp_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/evm.rs', 'harness/l/src/fill0.rs', 'harness/l/src/fill1.rs', 'harness/l/src/fill2.rs', 'harness/l/src/fill3.rs', 'harness/l/src/lib.rs', 'harness/w/Cargo.toml', 'harness/w/src/lib.rs', 'offline.log', 'plan.json', 'run.py', 'withdrawn.json']", src)
if __name__ == "__main__":
    unittest.main()
