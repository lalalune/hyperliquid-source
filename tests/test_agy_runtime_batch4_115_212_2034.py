"""Regression: test_agy_runtime_batch4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_runtime_batch4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/main.rs', 'harness/sampler.rs', 'harness/server.rs', 'harness/snap.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
