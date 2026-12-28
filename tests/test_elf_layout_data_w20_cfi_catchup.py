"""Tests for RE-002 #11364 elf-layout-data w20 (CFI catch-up) and w19 (.eh_frame_hdr catch-up)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
W20 = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w20-cfi-catchup"
W19 = ROOT / "research/work-items/RE-002-i11364-elf-layout-data-w19-eh-frame-hdr-catchup"
PACKETS = {
    W20: (("research/data-windows/elf-layout-data-w20-eh-frame.json",
           "research/data-windows/elf-layout-data-w20-eh-frame-hdr.json"), ("records.tsv", "eh_frame.bin", "hdr.bin")),
    W19: (("research/data-windows/elf-layout-data-w19-eh-frame-hdr.json",), ("entries.tsv", "hdr.bin")),
}
NODE = ROOT / "artifacts/node/115/hl-node"


class TestPackets(unittest.TestCase):
    def test_manifest_sha256(self):
        for packet in PACKETS:
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w20-cfi-catchup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'eh_frame.bin', 'hdr.bin', 'offline.log', 'records.tsv', 'register.py', 'summary.json'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-elf-layout-data-w19-eh-frame-hdr-catchup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'entries.tsv', 'hdr.bin', 'offline.log', 'register.py', 'summary.json'])
            lines = [l for l in (packet / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
            self.assertGreaterEqual(len(lines), 6)
            for line in lines:
                want, rel = line.split(None, 1)
                self.assertEqual(hashlib.sha256((packet / rel).read_bytes()).hexdigest(), want, rel)

    def test_shards_and_pins(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        for packet, (shards, pinned) in PACKETS.items():
            summary = json.loads((packet / "summary.json").read_text())
            total = 0
            for shard in shards:
                self.assertIn(shard, reg["shards"])
                for w in json.loads((ROOT / shard).read_text())["data_windows"]:
                    self.assertEqual(w["target"], "node115")
                    total += w["size"]
            self.assertEqual(total, summary["bytes"])
            for name in pinned:
                rel = f"research/work-items/{packet.name}/{name}"
                self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_check_and_self_test(self):
        for packet in PACKETS:
            for flag in ("--check", "--self-test"):
                res = subprocess.run([sys.executable, "-O", "-B", str(packet / "register.py"), flag],
                                     cwd=ROOT, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{packet.name} {flag} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
