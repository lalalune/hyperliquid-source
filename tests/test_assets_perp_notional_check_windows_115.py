"""Windows for the upper perp notional check of node #115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-perp-notional-check-windows"


class PerpNotionalCheckWindows(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-perp-notional-check-windows/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'census.json', 'offline.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("2 windows 446 bytes 415 raw-equal", run.stdout)
        self.assertIn("0x276d0f0 223 raw-equal 207 got 0x64e4e88 -> 0x3d19870 literals equal 3", run.stdout)

    def test_registered_once(self):
        rows = json.loads((ROOT / "research/byte-windows/assets-perp-notional-check.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(0x276d0f0, 0x276d1cf), (0x5b00f70, 0x5b0104f)])
        self.assertEqual({w["component"] for w in rows}, {"assets"})


if __name__ == "__main__":
    unittest.main()
