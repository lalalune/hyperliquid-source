"""Offline checks for RE-008-i3928-staking-type-owner-chains-115."""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-type-owner-chains-115"


def as_recorded(output):
    """verify.py prints the live owner of each graph node; name later foundation windows as the log does.

    The packet left these four nodes to the foundation owner review, and foundation has since registered two of them.
    """
    return re.sub(r"^(graph node (?:0x3ef45b0|0x48045b0|0x597a430|0x59a2590) +\d+ B) foundation .*$",
                  r"\1 unregistered", output, flags=re.M)


class StakingTypeOwnerChains115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_graph_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(as_recorded(run.stdout), (PACKET / "offline.log").read_text().split(chr(10), 1)[1])
        # Only the four nodes without a window may gain one; a moved, resized or re-owned node still differs.
        for old, new in (("0x59a2590  1055 B", "0x59a2590  1056 B"), ("0x597a430", "0x597a431"),
                         ("0x376b250  1059 B foundation", "0x376b250  1059 B bridge")):
            self.assertIn(old, run.stdout)
            self.assertNotEqual(as_recorded(run.stdout.replace(old, new)), as_recorded(run.stdout))


if __name__ == "__main__":
    unittest.main()
