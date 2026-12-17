"""Tests for RE-001-node115-foundation-smallmap-content-wave5 (#115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WI = ROOT / "research/work-items/RE-001-node115-foundation-smallmap-content-wave5"
SHARD = ROOT / "research/byte-windows/foundation-smallmap-content-wave5.json"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class FoundationSmallMapContentWave5Test(unittest.TestCase):
    def test_zero_registry_deps_and_manifest_pins(self) -> None:
        lock_txt = (WI / "Cargo.lock").read_text()
        self.assertEqual(lock_txt.count("registry+"), 0, "Cargo.lock must have 0 crates.io entries")

        meta = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/foundation-smallmap-content-wave5.json", meta["shards"])
        ev = meta["evidence_sha256"]
        rec_rel = "research/work-items/RE-001-node115-foundation-smallmap-content-wave5/records.json"
        bod_rel = "research/work-items/RE-001-node115-foundation-smallmap-content-wave5/bodies.bin"
        self.assertEqual(ev[rec_rel], sha256_file(WI / "records.json"))
        self.assertEqual(ev[bod_rel], sha256_file(WI / "bodies.bin"))

        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        rec = json.loads((WI / "records.json").read_text())
        self.assertEqual(len(shard["windows"]), rec["window_count"])
        self.assertGreaterEqual(rec["first_party_count"], 140)
        self.assertGreaterEqual(rec["first_party_bytes"], 85_000)

    def test_verify_stored_and_negative_controls(self) -> None:
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("artifacts/node/115/hl-node not present")
        r1 = subprocess.run(
            [sys.executable, str(WI / "rebuild.py"), "--skip-build"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("VERIFIED", r1.stdout)
        r2 = subprocess.run(
            [sys.executable, str(WI / "rebuild.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("SELF-TEST PASS: 5/5", r2.stdout)


if __name__ == "__main__":
    unittest.main()
