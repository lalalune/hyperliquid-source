"""Unit tests for RE-011 node #115 clean-room bridge callees 0x3968880 & 0x396d0a0 (pure stdlib)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-agy-bridge-bvs-callees"
SHARD = ROOT / "research/byte-windows/agy-bridge-bvs-callees.json"
TARGET = ROOT / "artifacts/node/115/hl-node"

spec = importlib.util.spec_from_file_location("agy_bridge_bvs_callees_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AgyBridgeBvsCallees115Tests(unittest.TestCase):
    def test_manifest_and_harness_hygiene(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-agy-bridge-bvs-callees/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/jem/src/lib.rs', 'harness/mid/Cargo.toml', 'harness/mid/src/lib.rs', 'harness/src/main.rs', 'harness/u2/Cargo.toml', 'harness/u2/src/lib.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        for want, name in rows:
            got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
        verify.audit_harness_hygiene(PACKET / "harness")

    def test_registry_shard_and_zero_overlaps(self):
        rec_data = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        verify.verify_registry(ROOT, rec_data)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), 2)
        self.assertEqual([w["start"] for w in shard["windows"]], [0x3968880, 0x396D0A0])

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_static_match_and_negative_controls(self):
        raw, tsec = verify.load_target_text(ROOT)
        rec_data = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        rebuilt_all = (PACKET / "rebuilt.bin").read_bytes()
        placed_all = (PACKET / "placed.bin").read_bytes()
        total_bytes, total_relocs = verify.verify_static(ROOT, rec_data, rebuilt_all, placed_all, raw, tsec)
        self.assertEqual(total_bytes, 1932)
        self.assertGreater(total_relocs, 0)
        self.assertEqual(verify.run_static_controls(ROOT, rec_data, rebuilt_all, placed_all, raw, tsec), 7)


if __name__ == "__main__":
    unittest.main()
