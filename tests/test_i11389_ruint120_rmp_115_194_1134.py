"""Regression: test_i11389_ruint120_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11389_ruint120_rmp_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'RUINT-LICENSE-MIT', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/src/both.rs', 'harness/src/cases.rs', 'harness/src/decode.rs', 'harness/src/encode.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/tail.rs', 'offline.log', 'records.json', 'sweep_survey.py']", src)
if __name__ == "__main__":
    unittest.main()
