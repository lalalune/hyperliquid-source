"""hl-node-dockerfile-username-data-dir: regression test (seri229)."""
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "src/hl-node/Dockerfile"


class RegressionTests(unittest.TestCase):
    def test_fix_present(self):
        text = TARGET.read_text(encoding="utf-8")
        self.assertIn('ENV HL_DATA_DIR=/home/${USERNAME}/hl/data', text)
        self.assertIn('VOLUME ["${HL_DATA_DIR}"]', text)
        self.assertNotIn('/home/hluser', text)


if __name__ == "__main__":
    unittest.main()
