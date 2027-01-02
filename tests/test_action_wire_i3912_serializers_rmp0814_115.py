"""Verification tests for RE-010-i3912-action-serializers-rmp0814 (#3912, node #115)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-010-i3912-action-serializers-rmp0814"
SHARD = ROOT / "research/byte-windows/action-wire-i3912-serializers-rmp0814.json"


class TestActionWireI3912SerializersRmp0814(unittest.TestCase):
    def test_manifest_and_zero_registry_lock(self):
        manifest = PKG / "MANIFEST.sha256"
        self.assertTrue(manifest.exists())
        entries = [ln.strip() for ln in manifest.read_text(encoding='utf-8').splitlines() if ln.strip()]
        self.assertGreaterEqual(len(entries), 15)
        for line in entries:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKG / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"digest mismatch for {rel}")
        lock = (PKG / "harness/Cargo.lock").read_text(encoding='utf-8')
        self.assertNotIn("registry+", lock, "Cargo.lock must have 0 crates.io registry entries")

    def test_rebuild_self_test_and_shard_registration(self):
        res = subprocess.run(
            [sys.executable, str(PKG / "rebuild.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS:", res.stdout)
        self.assertIn("controls=5/5", res.stdout)

        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        ws = shard["windows"]
        self.assertGreaterEqual(len(ws), 190)
        tot_b = sum(w["end"] - w["start"] for w in ws)
        self.assertGreaterEqual(tot_b, 110000)
        fp_ws = [w for w in ws if w.get("component") == "action-wire"]
        self.assertGreaterEqual(len(fp_ws), 175)
        for w in ws:
            if w.get("component") != "action-wire" and "L1Map" not in w["label"]:
                self.assertEqual(w.get("dependency"), "vendored-crates")


if __name__ == "__main__":
    unittest.main()
