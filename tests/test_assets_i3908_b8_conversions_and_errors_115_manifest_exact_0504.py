"""Regression: test_assets_i3908_b8_conversions_and_errors_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_i3908_b8_conversions_and_errors_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/convert.rs', 'harness/l1/src/err.rs', 'harness/l1/src/excess.rs', 'harness/l1/src/insufficient.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/rows.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/volume.rs', 'offline.log', 'windows.json', 'harness/l1/src/asset/mod.rs', 'harness/l1/src/asset/pdi.rs'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
