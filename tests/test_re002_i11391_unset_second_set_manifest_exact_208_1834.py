"""Regression: research/work-items/RE-002-i11391-unset-second-set/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-unset-second-set/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'build.sh', 'builds.json', 'code.json', 'code.py', 'compare.py', 'harness-k256-0.13.3/Cargo.lock', 'harness-k256-0.13.3/Cargo.toml', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'results.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
