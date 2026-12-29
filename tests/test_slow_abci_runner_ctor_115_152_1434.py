"""Regression: test_slow_abci_runner_ctor_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_slow_abci_runner_ctor_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/boundary/Cargo.toml', 'harness/boundary/src/lib.rs', 'harness/src/main.rs', 'harness/src/runner.rs', 'harness/src/slow.rs', 'model.json', 'offline.log', 'records.json', 'result.json']", src)
if __name__ == "__main__":
    unittest.main()
