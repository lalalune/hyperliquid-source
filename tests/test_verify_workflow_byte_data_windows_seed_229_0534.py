"""verify-workflow-byte-data-windows-seed: regression test (seri229)."""
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / ".github/workflows/verify.yml"


class RegressionTests(unittest.TestCase):
    def test_fix_present(self):
        text = TARGET.read_text(encoding="utf-8")
        self.assertIn("research/byte-windows.json 'research/byte-windows/*.json' research/data-windows.json 'research/data-windows/*.json'", text)
        self.assertIn('tools/byte_progress.py', text)


if __name__ == "__main__":
    unittest.main()
