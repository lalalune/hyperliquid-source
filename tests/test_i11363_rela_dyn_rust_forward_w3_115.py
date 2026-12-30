"""Tests for RE-002 #11363 Rust forward-predicted .rela.dyn Wave 3 packet."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3"
SHARD = ROOT / "research/data-windows/i11363-rela-dyn-rust-forward-w3.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class TestRelaDynRustForwardW3115(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'predict.py', 'rela.bin', 'relocations.tsv', 'summary.json'])
        lines = [l.strip() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split(None, 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, rel)

    def test_shard_and_pins(self):
        doc = json.loads(SHARD.read_text())
        ws = doc["data_windows"]
        self.assertEqual(sum(w["size"] for w in ws), 107064)
        self.assertEqual(len(ws), 1922)
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/i11363-rela-dyn-rust-forward-w3.json", reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3/relocations.tsv",
            "research/work-items/RE-002-i11363-rela-dyn-rust-forward-w3/rela.bin",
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
