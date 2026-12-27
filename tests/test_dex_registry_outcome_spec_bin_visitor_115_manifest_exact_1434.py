"""Regression: test_dex_registry_outcome_spec_bin_visitor_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_outcome_spec_bin_visitor_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness-book/Cargo.lock', 'harness-book/Cargo.toml', 'harness-book/b/Cargo.toml', 'harness-book/b/src/main.rs', 'harness-book/l/Cargo.toml', 'harness-book/l/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'plan.json', 'visit.py']", src)
if __name__ == "__main__":
    unittest.main()
