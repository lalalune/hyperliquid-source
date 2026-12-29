"""Regression tests for RE-002-i11389-vendor-wave5 (5 FDEs, 5,321 B)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-002-i11389-vendor-wave5"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class VendorWave5I11389Tests(unittest.TestCase):
    def test_manifest_and_no_home_leaks(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-vendor-wave5/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b_idx/Cargo.toml', 'harness/b_idx/src/main.rs', 'harness/b_lru/Cargo.toml', 'harness/b_lru/src/main.rs', 'harness/l_idx/Cargo.toml', 'harness/l_idx/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        entries = [
            line.strip().split("  ", 1)
            for line in manifest.read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual(len(entries), 13)
        for digest, rel in entries:
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            self.assertEqual(sha256_file(target), digest, f"digest mismatch on {rel}")
            if not rel.endswith(".bin"):
                txt = target.read_text()
                self.assertNotIn("/home/", txt, f"/home/ path leaked in {rel}")

    def test_forbid_unsafe_and_lockfile_hygiene(self) -> None:
        rs_files = sorted((PACKET / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 3)
        for rs in rs_files:
            head = rs.read_text().splitlines()[:5]
            self.assertIn("#![forbid(unsafe_code)]", head, f"missing forbid(unsafe_code) in {rs}")
        lock_txt = (PACKET / "harness" / "Cargo.lock").read_text()
        self.assertNotIn("signal-hook-registry", lock_txt)

    def test_records_and_bodies_integrity(self) -> None:
        data = json.loads((PACKET / "records.json").read_text())
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(data["target_sha256"], NODE115_SHA256)
        self.assertTrue(data["deterministic_double_build"])
        self.assertEqual(data["total_bytes"], 5321)
        self.assertEqual(len(bodies), 5321)
        self.assertEqual(len(data["records"]), 5)
        self.assertEqual(len(data["negative_controls"]), 5)
        for nc in data["negative_controls"]:
            self.assertTrue(nc["rejected"])
            self.assertGreater(nc["min_non_reloc_diffs"], 0)

        seen_ids = set()
        for r in data["records"]:
            self.assertNotIn(r["id"], seen_ids)
            seen_ids.add(r["id"])
            self.assertEqual(r["non_relocation_diffs"], 0)
            self.assertEqual(r["end"] - r["start"], r["source_length"])
            chunk = bodies[r["source_offset"] : r["source_offset"] + r["source_length"]]
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), r["source_body_sha256"])
            self.assertTrue(r["relocations"])
            for rel in r["relocations"]:
                self.assertEqual(rel["width"], 4)
                self.assertIn(rel["kind"], (2, 4, 9, 41, 42))
                self.assertIsInstance(rel["addend"], int)
                self.assertGreaterEqual(rel["offset"], 0)
                self.assertLessEqual(rel["offset"] + rel["width"], r["source_length"])

    def test_live_rebuild_when_node115_and_rustc_present(self) -> None:
        node = (
            Path(os.environ["HL_NODE_115"])
            if os.environ.get("HL_NODE_115")
            else ROOT / "artifacts" / "node" / "115" / "hl-node"
        )
        if not node.is_file() or not shutil.which("cargo"):
            self.skipTest("Node #115 ELF or cargo unavailable")
        r = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"verify.py failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
