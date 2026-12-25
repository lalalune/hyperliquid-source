import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-history-row-identity"


class TestNode115StakingHistoryRowIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 656 byte changes, 7 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x3BE6F50, 0x3BE71FC))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 684)


if __name__ == "__main__":
    unittest.main()
