"""Regression: test_bole_capped_change_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_bole_capped_change_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/collect-objects.sh', 'harness/l1/Cargo.toml', 'harness/l1/src/bole/capped.rs', 'harness/l1/src/bole/company.rs', 'harness/l1/src/bole/health.rs', 'harness/l1/src/bole/mod.rs', 'harness/l1/src/bole/types.rs', 'harness/l1/src/lib.rs', 'offline.log', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
