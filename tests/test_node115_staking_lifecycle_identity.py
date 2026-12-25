import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-lifecycle-identity"


class TestNode115StakingLifecycleIdentity(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("controls rejected: 7762 byte changes, 80 destinations", res.stdout)

    def test_complete_extent(self):
        row, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((row["start"], row["end"]), (0x3C3D480, 0x3C3F412))
        self.assertEqual(row["comparison"]["non_relocation_difference_offsets"], [])
        self.assertEqual(row["comparison"]["bytes"], 8082)
        self.assertEqual(len(row["unwind"]["lsda"]), 2 * 220)
        self.assertEqual(len(row["callees"]), 17)

    def test_error_tags_agree_with_the_reconstruction(self):
        packet = (PACKET / "lifecycle.rs").read_text()
        model = (ROOT / "src/node115-staking/src/validator_lifecycle.rs").read_text()
        for name, constant in (("TooMany", "TOO_MANY_VALIDATORS"),
                               ("DuplicateIp", "VALIDATOR_IP_ALREADY_USED"),
                               ("DuplicateSigner", "VALIDATOR_SIGNER_ALREADY_USED"),
                               ("SignerRecent", "VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE"),
                               ("OtherRecent", "OTHER_VALIDATOR_RECENT_SIGNER_OR_IP_CHANGE"),
                               ("SignerIsUser", "VALIDATOR_SIGNER_ADDRESS_CONFLICT"),
                               ("Delegated", "CANNOT_UNREGISTER_WITH_DELEGATIONS"),
                               ("Input", "INVALID_INPUT"),
                               (r"TooLong\(Excess\)", "PROFILE_INPUT_TOO_LONG")):
            ours = int(re.search(r"\b" + name + r" = (0x[0-9a-f]+)", packet)[1], 16)
            theirs = int(re.search(r"\bTAG_" + constant + r": u16 = (\w+);", model)[1], 0)
            self.assertEqual(ours, theirs, constant)


if __name__ == "__main__":
    unittest.main()
