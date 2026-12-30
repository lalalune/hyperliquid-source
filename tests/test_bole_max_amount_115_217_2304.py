"""Regression: test_bole_max_amount_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bole_max_amount_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/cons/Cargo.toml', 'harness/cons/src/company.rs', 'harness/cons/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/bole/health.rs', 'harness/l1/src/bole/mod.rs', 'harness/l1/src/bole/reserve.rs', 'harness/l1/src/bole/user_state.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/meta.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
