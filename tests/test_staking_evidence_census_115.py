"""Offline checks for RE-008-i3928-staking-evidence-census-115."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-evidence-census-115"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class StakingEvidenceCensus115(unittest.TestCase):
    def test_census_reproduces(self):
        spec = importlib.util.spec_from_file_location("staking_evidence_census_115", PACKET / "census.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rows = mod.main([])
        self.assertEqual(len(rows), 309)
        self.assertIn("l1/src/c_staking/jailing.rs", rows[0x3c3c260])
        self.assertEqual(mod.kind("struct CStaking with 26 elements"), "state")
        self.assertEqual(mod.kind("struct variant CSignerAction::VoteJail with 2 elements"), "action")
        self.assertIsNone(mod.kind("struct ValidatorConfig with 2 elements"))
        self.assertIsNone(mod.kind("struct Header with 23 elements"))


if __name__ == "__main__":
    unittest.main()
