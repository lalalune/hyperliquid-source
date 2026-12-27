"""Verification tests for RE-001-node115-foundation-l1map-insert-wave4 (node #115)."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-l1map-insert-wave4"
SHARD = ROOT / "research/byte-windows/foundation-l1map-insert-wave4.json"


class TestFoundationL1MapInsertWave4(unittest.TestCase):
    def test_manifest_and_zero_registry_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-l1map-insert-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'rust-toolchain.toml', 'src/l1_map.rs', 'src/main.rs'])
        manifest = (PKT / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 9)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            target = (PKT / rel).resolve()
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256(target.read_bytes()).hexdigest(), digest, rel)

        lock_text = (PKT / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)
        self.assertNotIn("crates.io", lock_text)

    def test_rebuild_self_test_and_negative_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PKT / "rebuild.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("SELF-TEST PASS:", res.stdout)
        self.assertIn("4/4 negative controls rejected", res.stdout)

    def test_shard_matches_records_and_ownership(self):
        rec_data = json.loads((PKT / "records.json").read_text())
        shard_obj = json.loads(SHARD.read_text())
        self.assertEqual(shard_obj["schema_version"], 1)
        shard_windows = shard_obj["windows"]
        self.assertEqual(len(shard_windows), len(rec_data["records"]))
        rec_by_start = {r["start"]: r for r in rec_data["records"]}
        fp_count = dep_count = 0
        for w in shard_windows:
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["component"], "foundation")
            r = rec_by_start[w["start"]]
            self.assertEqual(w["end"], r["end"])
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
            orig = w
            while isinstance(orig, dict) and orig["source"]["body_sha256"] != r["source_body_sha256"] and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
                self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                                 (w["start"], w["end"], w["target_body_sha256"]))
            self.assertEqual(orig["source"]["length"], r["source_size"])
            self.assertEqual(orig["source"]["offset"], r["source_offset"])
            self.assertEqual(orig["source"]["body_sha256"], r["source_body_sha256"])
            if r["dependency"] is None:
                self.assertNotIn("dependency", w)
                self.assertEqual(orig["source_kind"], "first-party clean-room rebuild")
                fp_count += 1
            else:
                self.assertEqual(w["dependency"], r["dependency"])
                self.assertEqual(w["source_kind"], "sysroot-crate rebuild")
                dep_count += 1
        self.assertEqual(fp_count, rec_data["totals"]["first_party_windows"])
        self.assertEqual(dep_count, rec_data["totals"]["dependency_windows"])


if __name__ == "__main__":
    unittest.main()
