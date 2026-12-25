"""Offline checks for RE-008-i3928-staking-finish-owners-115."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-finish-owners-115"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class StakingFinishOwners115(unittest.TestCase):
    def test_owner_facts(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
