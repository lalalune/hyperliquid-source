"""Regression tests for RE-007-i3920-dex-registry-abstraction-wave1 (9 FDEs, 18,643 B)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-007-i3920-dex-registry-abstraction-wave1"
NODE115_BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class DexRegistryAbstractionWave1Tests(unittest.TestCase):
    def test_manifest_and_hygiene(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-dex-registry-abstraction-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/direct/Cargo.toml', 'harness/direct/src/main.rs', 'harness/rec/Cargo.toml', 'harness/rec/src/main.rs', 'harness/timed/Cargo.toml', 'harness/timed/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        parsed = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(parsed), 15)
        for digest, rel in parsed:
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            self.assertEqual(sha256_file(target), digest, f"digest mismatch on {rel}")
            if not rel.endswith(".bin"):
                txt = target.read_text()
                self.assertNotIn("/home/", txt, f"/home/ path leaked in {rel}")
        rs_files = sorted((PACKET / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 4)
        for rs in rs_files:
            head = rs.read_text().splitlines()[:5]
            self.assertIn("#![forbid(unsafe_code)]", head, f"missing forbid(unsafe_code) in {rs}")

    def test_records_bodies_and_live_registry_non_overlap(self) -> None:
        data = json.loads((PACKET / "records.json").read_text())
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(data["target_sha256"], NODE115_SHA256)
        self.assertEqual(data["component"], "dex-registry")
        self.assertEqual(data["external_crates"], 0)
        self.assertTrue(data["deterministic_double_build"])
        self.assertEqual(data["total_windows"], 9)
        self.assertEqual(data["total_bytes"], 18643)
        self.assertEqual(len(bodies), 18643)
        self.assertEqual(len(data["records"]), 9)
        self.assertEqual(len(data["negative_controls"]), 3)
        self.assertTrue(all(c["rejected"] for c in data["negative_controls"]))

        own_ids = {r["id"] for r in data["records"]}
        reg = byte_progress.load_registry(ROOT)
        for rec in data["records"]:
            self.assertEqual(rec["component"], "dex-registry")
            self.assertEqual(rec["non_relocation_diffs"], 0)
            self.assertEqual(rec["end"] - rec["start"], rec["size"])
            for rel in rec["relocations"]:
                self.assertEqual(rel["width"], 4)
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["offset"], int)
            for w in reg["windows"]:
                if w["id"] in own_ids:
                    continue
                overlaps = w["start"] < rec["end"] and w["end"] > rec["start"]
                self.assertFalse(overlaps, f"{rec['id']} overlaps existing window {w['id']}")

    def test_offline_rebuild_and_compare(self) -> None:
        self.assertTrue(NODE115_BIN.is_file(), "Node #115 binary required")
        r = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"verify.py failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("PASS: 9 windows, 18643 B", r.stdout)


if __name__ == "__main__":
    unittest.main()
