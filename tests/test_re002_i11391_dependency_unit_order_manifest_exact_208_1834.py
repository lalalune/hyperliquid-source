"""Regression: research/work-items/RE-002-i11391-dependency-unit-order/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-dependency-unit-order/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'build.sh', 'builds.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/chrono/Cargo.toml', 'harness/iana-time-zone/Cargo.toml', 'harness/iana-time-zone/src/lib.rs', 'harness/rust_decimal/Cargo.toml', 'harness/rust_decimal/build.rs', 'harness/src/main.rs', 'offline.log', 'order.py', 'padding.json', 'padding.py', 'results.json', 'sources.py', 'variants.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
