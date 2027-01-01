"""gitattributes-bin-text-normalization: regression test (seri229)."""
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / ".gitattributes"


class RegressionTests(unittest.TestCase):
    def test_fix_present(self):
        text = TARGET.read_text(encoding="utf-8")
        self.assertIn('\n*.bin -text\n', text)


if __name__ == "__main__":
    unittest.main()
