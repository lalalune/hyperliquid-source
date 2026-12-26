"""Regression: test_json_pretty_l1map_optstr_p10_115 must not false-pass on dropped/substring evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_json_pretty_l1map_optstr_p10_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("log_lines[i:i + len(out_lines)] == out_lines", src)
        self.assertNotIn("assertIn(out.getvalue()", src)
        self.assertNotIn("assertIn(done.stdout,", src)
        log = ["header", "functions 1", "PASS"]
        partial = ["unctions 1"]
        self.assertFalse(any(log[i:i+len(partial)] == partial for i in range(len(log)-len(partial)+1)))

if __name__ == "__main__":
    unittest.main()
