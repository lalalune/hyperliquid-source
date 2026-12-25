import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-lock-and-debit-identity"


class TestNode115StakingLockAndDebitIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 1220 byte changes, 8 destinations", res.stdout)

    def test_complete_extents(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in records],
                         [(0x4221CA0, 0x4221F3C), (0x3D5DFB0, 0x3D5E1F8)])
        for r in records:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertEqual(r["comparison"]["bytes"], r["end"] - r["start"])


if __name__ == "__main__":
    unittest.main()
