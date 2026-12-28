"""Regression: test_node_runtime_cli_drop_glue_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_cli_drop_glue_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'cli.rs', 'compiler.json', 'fold.json', 'offline.log', 'placed.bin', 'records.json', 'tables.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
