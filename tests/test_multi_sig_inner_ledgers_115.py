"""Check the #115 anchors of RE-010-i11358-multi-sig-inner-ledgers."""
import hashlib
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i11358-multi-sig-inner-ledgers"


class MultiSigInnerLedgersTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['research/work-items/RE-010-i11358-multi-sig-inner-ledgers/README.md', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/arms.py', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/arms.tsv', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/check.py', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/offline.log', 'tests/test_multi_sig_inner_ledgers_115.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_anchors(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("anchors 105 match; 105 flips each caught once; callers of 10 functions are as listed", run.stdout)

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone unavailable")
    def test_arms(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "arms.py", "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("arms.tsv reproduced; 2 controls each change arm 34 only", run.stdout)


if __name__ == "__main__":
    unittest.main()
