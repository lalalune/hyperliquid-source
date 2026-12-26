"""Regression: test_i3929_p01_axum_url_params_next_115 must not false-pass on dropped/substring evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i3929_p01_axum_url_params_next_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("'addresses.txt', 'build.sh'", src)
        self.assertIn("log_lines[i:i + len(out_lines)] == out_lines", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
