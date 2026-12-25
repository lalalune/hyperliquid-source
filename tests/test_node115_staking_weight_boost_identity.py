import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-weight-boost-identity"


class TestNode115StakingWeightBoostIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 3324 byte changes, 39 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x4224B30, 0x42258C8))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 3480)
        self.assertEqual([c["bytes"] for c in row["callees"]], [532, 155, 155])

    def test_top_up_keeps_two_thirds(self):
        """The formula in the README is the least top-up with that property."""
        def holds(all_, kept, largest, size, each):
            return 3 * (kept - largest + (size - 1) * each) > 2 * (all_ + size * each)

        for size in range(4, 9):
            for all_ in range(0, 60, 7):
                for kept in range(0, all_ + 1, 3):
                    for largest in range((kept + size - 1) // size, kept + 1, 2):
                        need = 2 * all_ + 3 * largest - 3 * kept
                        if need < 0:
                            continue
                        each = -(-(need + 1) // (size - 3))
                        self.assertTrue(holds(all_, kept, largest, size, each))
                        self.assertFalse(holds(all_, kept, largest, size, each - 1))


if __name__ == "__main__":
    unittest.main()
