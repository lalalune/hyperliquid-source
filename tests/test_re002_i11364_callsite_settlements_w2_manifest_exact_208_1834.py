"""Regression: research/work-items/RE-002-i11364-callsite-settlements-w2/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-callsite-settlements-w2/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'box376_or_arc/Cargo.lock', 'box376_or_arc/Cargo.toml', 'box376_or_arc/jem/Cargo.toml', 'box376_or_arc/mylib/Cargo.toml', 'box376_or_arc/mylib/src/lib.rs', 'box376_or_arc/src/main.rs', 'offline.log', 'results.tsv', 'summary.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
