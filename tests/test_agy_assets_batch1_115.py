# SPDX-License-Identifier: MIT
"""Unit tests for RE-004-node115-agy-assets-batch1 (5 assets FDEs, +4,396 B)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WI = ROOT / "research/work-items/RE-004-node115-agy-assets-batch1"
SHARD = ROOT / "research/byte-windows/agy-assets-batch1.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyAssetsBatch1Node115(unittest.TestCase):
    def test_manifest_sha256_complete_and_valid(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-agy-assets-batch1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'crates/deployer_filter/Cargo.lock', 'crates/deployer_filter/Cargo.toml', 'crates/deployer_filter/src/lib.rs', 'crates/enum_drop/Cargo.lock', 'crates/enum_drop/Cargo.toml', 'crates/enum_drop/src/lib.rs', 'crates/fresh_px/Cargo.lock', 'crates/fresh_px/Cargo.toml', 'crates/fresh_px/src/lib.rs', 'crates/rmp_record/Cargo.lock', 'crates/rmp_record/Cargo.toml', 'crates/rmp_record/src/main.rs', 'records.json', 'verify.py'])
        manifest = WI / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        seen = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            target = WI / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {rel}")
            seen.add(rel)
        on_disk = {
            p.relative_to(WI).as_posix()
            for p in WI.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(seen, on_disk)

    def test_no_registry_dependencies(self):
        for cname in ("enum_drop", "deployer_filter", "fresh_px", "rmp_record"):
            lock = (WI / "crates" / cname / "Cargo.lock").read_text()
            self.assertNotIn("registry+", lock, f"registry+ in {cname}/Cargo.lock")

    def test_offline_verification_and_negative_controls(self):
        sys.path.insert(0, str(WI))
        import verify as batch_verify  # noqa: E402
        doc = batch_verify.check_offline_only()
        self.assertEqual(len(doc["records"]), 5)
        self.assertEqual(sum(r["length"] for r in doc["records"]), 4396)

    def test_shard_registered_pinned_and_load_coverage(self):
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 3)
        for w in shard["windows"]:
            self.assertEqual(w["component"], "assets")
            self.assertNotIn("dependency", w)
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/agy-assets-batch1.json", bw["shards"])
        for rel in (
            "research/byte-windows/agy-assets-batch1.json",
            "research/work-items/RE-004-node115-agy-assets-batch1/bodies.bin",
            "research/work-items/RE-004-node115-agy-assets-batch1/records.json",
        ):
            self.assertEqual(
                bw["evidence_sha256"][rel],
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
            )
        extra_pins = {
            "research/byte-windows/agy-assets-batch1.json",
            "research/work-items/RE-004-node115-agy-assets-batch1/bodies.bin",
            "research/work-items/RE-004-node115-agy-assets-batch1/records.json",
        }
        for w in shard["windows"]:
            extra_pins.add(w["source"]["path"])
            extra_pins.add(w["evidence"])
        mini = {
            "schema_version": bw["schema_version"],
            "targets": bw["targets"],
            "evidence_sha256": {k: bw["evidence_sha256"][k] for k in sorted(extra_pins)},
            "shards": ["research/byte-windows/agy-assets-batch1.json"],
            "windows": [],
        }
        work_dir = ROOT / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        with tempfile.NamedTemporaryFile(
            dir=work_dir, prefix="agy_assets_b1_", suffix=".json", mode="w", encoding="utf-8", delete=False
        ) as tf:
            json.dump(mini, tf)
            tmp_path = Path(tf.name)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
            acov = cov["components"]["assets"]
            self.assertEqual(acov["windows"], 3)
            self.assertEqual(acov["bytes"], 1956)
            self.assertEqual(acov["relocation_qualified_windows"], 3)
            self.assertGreaterEqual(acov["raw_equal_bytes"], 1838)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
