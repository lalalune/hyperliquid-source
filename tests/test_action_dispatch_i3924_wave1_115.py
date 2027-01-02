"""Regression tests for RE-010-i3924-action-dispatch-wave1 (6 FDEs, 3,784 B)."""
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
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-action-dispatch-wave1"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ActionDispatchI3924Wave1Tests(unittest.TestCase):
    def test_manifest_and_no_home_leaks(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        entries = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertEqual(len(entries), 9)
        for digest, rel in entries:
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            self.assertEqual(sha256_file(target), digest, f"digest mismatch on {rel}")
            if not rel.endswith(".bin"):
                txt = target.read_text(encoding='utf-8')
                self.assertNotIn("/home/", txt, f"/home/ path leaked in {rel}")

    def test_forbid_unsafe_in_all_harnesses(self) -> None:
        for rs in sorted((PACKET / "harness").glob("*.rs")):
            head = rs.read_text(encoding='utf-8').splitlines()[:5]
            self.assertIn("#![forbid(unsafe_code)]", head, f"missing forbid(unsafe_code) in {rs.name}")

    def test_records_and_bodies_integrity(self) -> None:
        data = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(data["target_sha256"], NODE115_SHA256)
        self.assertTrue(data["deterministic_double_build"])
        self.assertEqual(data["total_bytes"], 3784)
        self.assertEqual(len(bodies), 3784)
        self.assertEqual(len(data["records"]), 6)
        self.assertGreaterEqual(len(data["negative_controls"]), 5)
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
                self.assertGreaterEqual(rel["offset"], 0)
                self.assertLessEqual(rel["offset"] + rel["width"], r["source_length"])

    def test_live_rebuild_when_node115_and_rustc_present(self) -> None:
        node = (
            Path(os.environ["HL_NODE_115"])
            if os.environ.get("HL_NODE_115")
            else ROOT / "artifacts" / "node" / "115" / "hl-node"
        )
        if not node.is_file():
            alt = Path("/srv/lfs-cache/hl-node-115")
            if alt.is_file():
                node = alt
            else:
                self.skipTest("Node #115 binary not present on this host")
        if not (shutil.which("rustup") or shutil.which("rustc")):
            self.skipTest("rustc not present on this host")
        env = dict(os.environ)
        env["HL_NODE_115"] = str(node)
        r = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"verify.py failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("deterministic_double_build: PASS", r.stdout)
        self.assertIn("non_reloc_diffs=0", r.stdout)


if __name__ == "__main__":
    unittest.main()
