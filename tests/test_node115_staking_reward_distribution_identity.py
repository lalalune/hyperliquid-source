import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-reward-distribution-identity"


class TestNode115StakingRewardDistributionIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 5488 byte changes, 112 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x422ABF0, 0x422C320))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 5936)
        self.assertEqual(len(row["unwind"]["lsda"]), 2 * 148)
        self.assertEqual(len(row["callees"]), 7)

    def test_rates_agree_with_the_reconstruction(self):
        packet = (PACKET / "distribute.rs").read_text()
        ours = (ROOT / "src/node115-staking/src/rewards.rs").read_text()
        scale = re.search(r"commission_bps as f64 \* ([0-9.]+)", packet)[1]
        ceiling = re.search(r"\(0\.0\.\.=([0-9.]+)\)", packet)[1]
        for name, value in (("COMMISSION_BPS_SCALE", scale), ("REWARD_FRACTION_CEILING", ceiling)):
            theirs = re.search(name + r": f64 = ([0-9.e_-]+);", ours)[1]
            self.assertEqual(float(theirs.replace("_", "")), float(value), name)


if __name__ == "__main__":
    unittest.main()
