"""Check the #115 anchors of the vaultAddress lookup, and the tables of hl-node against them."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i11358-vault-address"


class VaultAddressTest(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if line.strip()), ['research/work-items/RE-010-i11358-vault-address/README.md', 'research/work-items/RE-010-i11358-vault-address/check.py', 'research/work-items/RE-010-i11358-vault-address/offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_target_code_has_the_anchors_and_tables(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("70 anchors match", run.stdout)
        self.assertIn("match vault_address.rs", run.stdout)


if __name__ == "__main__":
    unittest.main()
