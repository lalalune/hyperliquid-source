"""Regression: consensus wave-2 records top-level component must not say abci."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-agy-consensus-relocation-fields-w2"


class TestConsensusW2Component(unittest.TestCase):
    def test_top_level_component_matches_records_and_pre_promotion(self):
        doc = json.loads((PKT / "records.json").read_text())
        pre = json.loads((PKT / "pre_promotion.json").read_text())
        self.assertEqual(pre["component"], "consensus")
        self.assertEqual({r["component"] for r in doc["records"]}, {"consensus"})
        self.assertEqual(doc["component"], pre["component"])
        self.assertNotIn('"component": "abci"', (PKT / "verify.py").read_text())


if __name__ == "__main__":
    unittest.main()
