"""Tests for RE-002 #11363 Rust forward-predicted .rela.dyn Wave 4 packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4"
SHARD = ROOT / "research/data-windows/i11363-rela-dyn-rust-forward-w4.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestRelaDynRustForwardW4115(unittest.TestCase):
    def test_manifest_sha256(self):
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip('*') for ln in lines if ln.strip()}, {'README.md', 'predict.py', 'rela.bin', 'relocations.tsv', 'summary.json', 'offline.log'})
        for line in lines:
            want, rel = line.split(None, 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, rel)

    def test_shard_and_pins(self):
        doc = json.loads(SHARD.read_text())
        ws = doc["data_windows"]
        self.assertEqual(sum(w["size"] for w in ws), 33936)
        self.assertEqual(len(ws), 355)
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/i11363-rela-dyn-rust-forward-w4.json", reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4/relocations.tsv",
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w4/rela.bin",
        ):
            self.assertEqual(
                reg["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )

    @unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1_000_000, "node #115 binary absent")
    def test_check_and_self_test(self):
        for flag in ("--check", "--self-test"):
            res = subprocess.run(
                [sys.executable, "-O", "-B", str(PACKET / "predict.py"), flag],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{flag} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
