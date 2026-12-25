"""Tests for RE-001-i3925-p01-deposit-shares-narrow2 (node 115, issue 3925). No build is run here."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-deposit-shares-narrow2"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsDepositSharesNarrow2Tests(unittest.TestCase):
    def test_manifest(self):
        entries = [l.split(None, 1) for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(entries), 11)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("limit58: rebuilt add_deposit 2338 B, 529 insns; target 2367 B, 543 insns; equal normalized insns 378", log)
        self.assertIn("limit58: call encodings (e8, ff15) (13, 6); sequence equal to target: True; out-of-line btree Iter::next calls: 1", log)
        self.assertIn("recorded: rebuilt add_deposit 2594 B, 595 insns; target 2367 B, 543 insns; equal normalized insns 216", log)
        self.assertIn("registry windows overlapping 0x44ad9e0..0x44ae31f: []", log)
        self.assertNotIn("/home/", log)
        readme = (PACKET / "README.md").read_text()
        self.assertIn("partial, narrows", readme)
        self.assertIn("NOT part of the recorded build", readme)

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "narrow2.py")], cwd=str(ROOT),
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("target call encoding sequence: e8 e8 ff15 e8 e8 e8 e8 e8 e8 ff15 e8 e8 ff15 ff15 ff15 e8 e8 e8 ff15", out)
        log = (PACKET / "offline.log").read_text()
        for line in out.splitlines():
<<<<<<< HEAD
            if line.startswith("registry windows overlapping"):
                # The log predates the window that RE-001-node115-vaults-add-deposit registered for this function.
                self.assertIn(line.split(": ", 1)[1], ("[]", "['node115-node115-vaults-add-deposit-44ad9e0']"))
                continue
            self.assertIn(line, log)
=======
            if not line.startswith("registry windows overlapping "):  # the registry has changed since this record
                self.assertIn(line, log)
>>>>>>> origin/main


if __name__ == "__main__":
    unittest.main()
