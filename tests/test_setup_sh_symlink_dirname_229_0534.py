"""setup-sh-symlink-dirname: regression test (seri229)."""
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "scripts/setup.sh"


class RegressionTests(unittest.TestCase):
    def test_fix_present(self):
        text = TARGET.read_text(encoding="utf-8")
        self.assertIn('os.path.realpath(sys.argv[1])', text)
        self.assertNotIn('cd "$(dirname "$0")/.."', text)


if __name__ == "__main__":
    unittest.main()
