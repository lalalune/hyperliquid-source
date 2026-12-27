"""Verify the RE-001 foundation JSON harness neighbour packet (#115): manifest, census and shard."""
import hashlib
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-json-harness-neighbours"
SHARD = ROOT / "research/byte-windows/foundation-json-harness-neighbours.json"


class TestFoundationJsonHarnessNeighbours115(unittest.TestCase):
    def test_zero_registry_lockfile_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-json-harness-neighbours/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'offline.log', 'plan.json'])
        lock = (ROOT / "research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness/Cargo.lock").read_text(encoding="utf-8")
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
            ["python3", str(ROOT / "research/work-items/RE-010-alt-trading-state-json-decoders/census.py"), "--packet", str(PKT), "--verify"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("verified ", out)
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), doc["windows_total"])
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (128, 172717, 161180))


if __name__ == "__main__":
    unittest.main()
