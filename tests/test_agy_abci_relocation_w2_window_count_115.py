"""Regression: abci wave-2 verify docstring window count matches records."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-agy-abci-relocation-fields-w2"


class TestAbciW2WindowCount(unittest.TestCase):
    def test_docstring_count_matches_records_summary(self):
        doc = json.loads((PKT / "records.json").read_text())
        n = doc["summary"]["windows"]
        first = (PKT / "verify.py").read_text().splitlines()[0]
        self.assertIn(f"for {n} first-party abci windows", first)


if __name__ == "__main__":
    unittest.main()
