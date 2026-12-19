"""Offline checks for RE-008-i3928-staking-residual-ownership-115."""
import collections
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-residual-ownership-115"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class StakingResidualOwnership115(unittest.TestCase):
    def test_every_claimed_owner_has_evidence(self):
        spec = importlib.util.spec_from_file_location("staking_residual_ownership_115", PACKET / "verify.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rows = mod.main([])
        self.assertEqual(len(rows), 152)
        count = collections.Counter((g["owner"], g["status"]) for g in rows.values())
        self.assertEqual([count["staking", s] for s in ("established", "inferred", "open")], [17, 15, 19])
        self.assertEqual(count["unassigned", "open"], 63)


if __name__ == "__main__":
    unittest.main()
