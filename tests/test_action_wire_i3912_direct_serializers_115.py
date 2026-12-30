"""Verification tests for RE-010-i3912-direct-action-serializers (#3912, node #115)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-010-i3912-direct-action-serializers"
SHARD = ROOT / "research/byte-windows/action-wire-i3912-direct-serializers.json"


class TestActionWireI3912Wave5(unittest.TestCase):
    def test_manifest_and_zero_registry_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-direct-action-serializers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/containers.rs', 'harness/src/bin/containers2.rs', 'harness/src/bin/sd_only.rs', 'harness/src/bin/vg_only.rs', 'harness/src/main.rs', 'offline.log', 'rebuild.py', 'records.json'])
        manifest = PKG / "MANIFEST.sha256"
        self.assertTrue(manifest.exists())
        entries = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(entries), 10)
        for line in entries:
            expected, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKG / rel).read_bytes()).hexdigest(), expected, rel)
        self.assertNotIn("registry+", (PKG / "harness/Cargo.lock").read_text())

    def test_rebuild_self_test_and_shard(self):
        res = subprocess.run(
            [sys.executable, str(PKG / "rebuild.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("controls=5/5", res.stdout)
        ws = json.loads(SHARD.read_text())["windows"]
        self.assertGreaterEqual(len(ws), 208)
        self.assertGreaterEqual(sum(w["end"] - w["start"] for w in ws), 100464)
        for w in ws:
            if w["component"] != "action-wire" and "L1Map" not in w["label"]:
                self.assertIn(w.get("dependency"), ("vendored-crates", "rust-core", "rust-alloc", "rust-std"))


if __name__ == "__main__":
    unittest.main()
