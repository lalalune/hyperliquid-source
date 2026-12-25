"""Tests for RE-001-i3925-vaults-deposit-shares-narrow (node 115, issue 3925). No build is run here."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-deposit-shares-narrow"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsDepositSharesNarrowTests(unittest.TestCase):
    def test_manifest(self):
        entries = [l.split(None, 1) for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(entries), 11)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuilt add_deposit 2546 B, 591 insns; target 2367 B, 543 insns; equal normalized insns 199", log)
        self.assertIn("rebuilt call encodings (e8 direct, ff15 GOT): (12, 7)", log)
        self.assertIn("target call encodings (e8 direct, ff15 GOT): (13, 6)", log)
        self.assertIn("rebuilt add_deposit calls btree Iter::next: False", log)
        self.assertIn("registry windows overlapping 0x44ad9e0..0x44ae31f: []", log)
        self.assertNotIn("/home/", log)
        readme = (PACKET / "README.md").read_text()
        self.assertIn("partial, narrows", readme)
        self.assertNotIn("matches", readme.lower())

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "narrow.py")], cwd=str(ROOT),
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("target FDE 0x44ad9e0 size 2367", out)
        self.assertIn("target direct call 0x3905690 x2 FDE size 0x3aa", out)
        self.assertIn("target direct call 0x37c2a90 x1 FDE size 0x22c", out)
        log = (PACKET / "offline.log").read_text()
        for line in out.splitlines():
            if line.startswith("registry windows overlapping"):
                # The log predates the window that RE-001-node115-vaults-add-deposit registered for this function.
                self.assertIn(line.split(": ", 1)[1], ("[]", "['node115-node115-vaults-add-deposit-44ad9e0']"))
                continue
            self.assertIn(line, log)


if __name__ == "__main__":
    unittest.main()
