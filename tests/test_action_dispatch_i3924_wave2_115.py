"""Tests for RE-010-i3924-action-dispatch-wave2 (OutcomeTracker::find_active_venue 0x420e150)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-i3924-action-dispatch-wave2"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestActionDispatchI3924Wave2(unittest.TestCase):
    def test_manifest_and_forbid_unsafe_and_no_home_leaks(self) -> None:
        manifest = (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(manifest), 7)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            self.assertEqual(_sha256_file(p), digest, f"sha256 mismatch on {rel}")
            if rel.endswith((".rs", ".py", ".md", ".json", ".log")):
                text = p.read_text(encoding='utf-8')
                self.assertNotIn("/home/", text, f"path leak in {rel}")
        for rs in (PACKET / "harness").glob("*.rs"):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(encoding='utf-8'))

    def test_records_and_bodies_integrity(self) -> None:
        data = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(data["target_sha256"], NODE115_SHA256)
        self.assertTrue(data["deterministic_double_build"])
        self.assertEqual(data["total_bytes"], 789)
        self.assertEqual(data["total_raw_equal_bytes"], 766)
        self.assertEqual(data["total_relocations"], 6)
        self.assertGreaterEqual(len(data["negative_controls"]), 4)
        for nc in data["negative_controls"]:
            self.assertTrue(nc["rejected"])

        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(bodies), 789)
        self.assertEqual(len(data["records"]), 1)
        rec = data["records"][0]
        self.assertEqual(rec["start"], 0x420E150)
        self.assertEqual(rec["end"], 0x420E465)
        self.assertEqual(rec["source_offset"], 0)
        self.assertEqual(rec["source_length"], 789)
        self.assertEqual(rec["non_relocation_diffs"], 0)
        self.assertEqual(hashlib.sha256(bodies).hexdigest(), rec["source_body_sha256"])
        for rel in rec["relocations"]:
            self.assertEqual(rel["width"], 4)
            self.assertIsInstance(rel["kind"], int)

    def test_single_byte_body_mutation_detected(self) -> None:
        data = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        rec = data["records"][0]
        bodies = bytearray((PACKET / "bodies.bin").read_bytes())
        bodies[0] ^= 0xFF
        self.assertNotEqual(hashlib.sha256(bytes(bodies)).hexdigest(), rec["source_body_sha256"])

    def test_live_rebuild_when_node115_present(self) -> None:
        node_candidates = [
            Path(os.environ["HL_NODE_115"]) if os.environ.get("HL_NODE_115") else None,
            ROOT / "artifacts" / "node" / "115" / "hl-node",
            Path("/srv/lfs-cache/hl-node-115"),
        ]
        node = next((p for p in node_candidates if p and p.is_file() and p.stat().st_size > 1_000_000), None)
        if node is None:
            self.skipTest("Node #115 binary not present on this host")
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("deterministic_double_build: PASS", proc.stdout)
        self.assertIn("non_reloc_diffs=0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
