"""Regression: test_i11389_sealed_header_json_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_sealed_header_json_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/src/both.rs', 'harness/src/cases.rs', 'harness/src/decode.rs', 'harness/src/encode.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/tail.rs', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
