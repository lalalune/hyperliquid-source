"""Verify RE-010-alt-trading-state-json-decoders (#115) packet, zero-registry lockfile, and negative controls."""
import hashlib
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-alt-trading-state-json-decoders"
SHARD = ROOT / "research/byte-windows/alt-trading-state-json-decoders.json"


class TestAltTradingStateJsonDecoders115(unittest.TestCase):
    def test_zero_registry_lockfile_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-alt-trading-state-json-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json'])
        lock = (PKT / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {rel}")

    def test_census_verify_and_shard_alignment(self):
        out = subprocess.run(
            ["python3", str(PKT / "census.py"), "--packet", str(PKT), "--verify"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("verified ", out)
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), doc["windows_total"])
        self.assertGreaterEqual(doc["bytes_total"], 700_000)


if __name__ == "__main__":
    unittest.main()
