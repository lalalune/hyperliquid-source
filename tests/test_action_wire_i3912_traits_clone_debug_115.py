"""Verification tests for RE-010-i3912-action-traits-clone-debug (#3912, node #115)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-010-i3912-action-traits-clone-debug"
SHARD = ROOT / "research/byte-windows/action-wire-i3912-traits-clone-debug.json"


class TestActionWireI3912Wave7Traits(unittest.TestCase):
    def test_manifest_and_zero_registry_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-action-traits-clone-debug/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/action_traits_crate/Cargo.lock', 'harness/action_traits_crate/Cargo.toml', 'harness/action_traits_crate/src/bytes.rs', 'harness/action_traits_crate/src/deploy.rs', 'harness/action_traits_crate/src/hex.rs', 'harness/action_traits_crate/src/lib.rs', 'harness/action_traits_crate/src/outcome.rs', 'harness/action_traits_crate/src/payloads.rs', 'harness/action_traits_crate/src/types.rs', 'harness/action_traits_crate/src/unvalidated.rs', 'harness/action_traits_crate/src/user.rs', 'harness/action_traits_crate/src/validator.rs', 'harness/action_traits_crate/src/vote_global.rs', 'harness/src/main.rs', 'offline.log', 'rebuild.py', 'records.json'])
        manifest = PKG / "MANIFEST.sha256"
        self.assertTrue(manifest.exists())
        entries = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(entries), 15)
        for line in entries:
            expected, rel = line.split("  ", 1)
            self.assertNotIn("target", Path(rel).parts, "Cargo caches are not packet evidence")
            self.assertEqual(hashlib.sha256((PKG / rel).read_bytes()).hexdigest(), expected, rel)
        self.assertNotIn("registry+", (PKG / "harness/Cargo.lock").read_text())

    def test_rebuild_self_test_and_shard(self):
        res = subprocess.run(
            [sys.executable, str(PKG / "rebuild.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("controls=5/5", res.stdout)
        ws = json.loads(SHARD.read_text())["windows"]
        self.assertGreaterEqual(len(ws), 48)
        self.assertGreaterEqual(sum(w["end"] - w["start"] for w in ws), 13133)
        for w in ws:
            if w["component"] != "action-wire":
                self.assertIn(w.get("dependency"), ("vendored-crates", "rust-core", "rust-alloc", "rust-std"))


if __name__ == "__main__":
    unittest.main()
