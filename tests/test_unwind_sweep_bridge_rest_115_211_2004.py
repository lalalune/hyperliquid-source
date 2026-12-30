"""Regression: test_unwind_sweep_bridge_rest_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_unwind_sweep_bridge_rest_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'after.rs', 'compiled.json', 'extract.py', 'offline.log', 'placing.py', 'results.tsv', 'routing/Cargo.lock', 'routing/Cargo.toml', 'routing/src/main.rs', 'steps.tsv', 'texts.bin', 'texts.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
