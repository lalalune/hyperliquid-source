import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-eligibility-identity"


class TestNode115StakingEligibilityIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 1348 byte changes, 9 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x3D5D540, 0x3D5DAA8))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 1384)


if __name__ == "__main__":
    unittest.main()
