"""Regression: test_dex_registry_question_info_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_dex_registry_question_info_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'build.py', 'census.json', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/u/Cargo.toml', 'harness/u/src/err.rs', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'README.md'}", src)

if __name__ == "__main__":
    unittest.main()
