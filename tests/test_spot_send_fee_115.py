"""Check the #115 anchors of RE-010-i11358-spot-send-fee."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i11358-spot-send-fee"


class SpotSendFeeTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i11358-spot-send-fee/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-010-i11358-spot-send-fee/README.md', 'research/work-items/RE-010-i11358-spot-send-fee/check.py', 'research/work-items/RE-010-i11358-spot-send-fee/offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_target_code_has_the_anchors(self):
        if (ROOT / "artifacts/node/115/hl-node").stat().st_size < 1_000_000:
            self.skipTest("the artifact is an LFS pointer")
        run = subprocess.run([sys.executable, "-B", PACKET / "check.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("34 anchors match, and each rejects a changed byte", run.stdout)


if __name__ == "__main__":
    unittest.main()
