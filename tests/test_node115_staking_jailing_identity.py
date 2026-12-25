import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-jailing-identity"


class TestNode115StakingJailingIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 3201 byte changes, 52 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x3C3C260, 0x3C3CFB1))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 3409)
        self.assertEqual(len(row["unwind"]["lsda"]), 2 * 96)
        self.assertEqual(len(row["callees"]), 13)

    def test_status_codes_agree_with_the_reconstruction(self):
        packet = (PACKET / "jailing.rs").read_text()
        texts = "".join((ROOT / "src" / f).read_text() for f in
                        ("node115-staking/src/jailing.rs", "node115-staking-error-text/src/lib.rs"))
        for name, constant in (("Disabled", "STATUS_DISABLED"),
                               ("TooSoon", "MANUAL_UNJAIL_DISCRIMINANT"),
                               (r"JailedUntil\(super::time::Moment\)", "JAILED_UNTIL_DISCRIMINANT")):
            ours = int(re.search(name + r" = (0x[0-9a-f]+)", packet)[1], 16)
            theirs = int(re.search(constant + r": u16 = (\w+);", texts)[1], 0)
            self.assertEqual(ours, theirs, constant)


if __name__ == "__main__":
    unittest.main()
