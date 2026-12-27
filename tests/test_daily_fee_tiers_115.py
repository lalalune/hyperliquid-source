"""Interpret when #115 selects fee rates, and compare the recorded vectors."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11358-daily-fee-tiers"


class DailyFeeTiersTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i11358-daily-fee-tiers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-012-i11358-daily-fee-tiers/README.md', 'research/work-items/RE-012-i11358-daily-fee-tiers/check.py', 'research/work-items/RE-012-i11358-daily-fee-tiers/offline.log', 'research/work-items/RE-012-i11358-daily-fee-tiers/vectors.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_target_code_gives_the_vectors(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control "), 5)


if __name__ == "__main__":
    unittest.main()
