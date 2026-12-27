"""Interpret the checks of the #115 sub-account actions, and compare the recorded vectors."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i11358-sub-accounts"


class SubAccountsTest(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['research/work-items/RE-010-i11358-sub-accounts/README.md', 'research/work-items/RE-010-i11358-sub-accounts/check.py', 'research/work-items/RE-010-i11358-sub-accounts/offline.log', 'research/work-items/RE-010-i11358-sub-accounts/readers.tsv', 'research/work-items/RE-010-i11358-sub-accounts/vectors.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_target_code_gives_the_vectors(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control: "), 8)


if __name__ == "__main__":
    unittest.main()
