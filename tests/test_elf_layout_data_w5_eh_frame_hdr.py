"""Tests for RE-002 #11364 elf-layout-data w5 .eh_frame_hdr catch-up packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup"
SHARD = ROOT / "research/data-windows/elf-layout-data-w5-eh-frame-hdr.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestElfLayoutDataW5EhFrameHdr(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'entries.tsv', 'hdr.bin', 'offline.log', 'register.py', 'summary.json'])
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split(None, 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, rel)

    def test_shard_and_pins(self):
        doc = json.loads(SHARD.read_text())
        ws = doc["data_windows"]
        self.assertEqual(len(ws), 1314)
        self.assertEqual(sum(w["size"] for w in ws), 14104)
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/elf-layout-data-w5-eh-frame-hdr.json", reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/entries.tsv",
            "research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/hdr.bin",
        ):
            self.assertEqual(
                reg["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            res = subprocess.run(
                [sys.executable, "-O", "-B", str(PACKET / "register.py"), flag],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{flag} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
