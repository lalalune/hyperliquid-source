"""info-api-drop-checks-duplicate-json-key: regression test (seri229)."""
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tests/info_api_drop_checks.py"


class RegressionTests(unittest.TestCase):
    def test_fix_present(self):
        text = TARGET.read_text(encoding="utf-8")
        self.assertIn('object_pairs_hook=hook', text)
        self.assertIn('_loads_unique(refs.read_bytes())', text)
        self.assertIn('_loads_unique((path / "census.json").read_bytes())', text)
        self.assertNotIn('json.loads(refs', text)
        self.assertNotIn('json.loads((path', text)


if __name__ == "__main__":
    unittest.main()
