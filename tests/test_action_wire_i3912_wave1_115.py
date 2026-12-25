"""Offline and live verification tests for RE-010-i3912-action-wire-wave1."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-010-i3912-action-wire-wave1"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _find_node115() -> Path | None:
    for raw in [
        os.environ.get("HL_NODE_115", ""),
        "/srv/lfs-cache/hl-node-115",
        str(ROOT / "work" / "hl-node-115"),
        str(ROOT / "artifacts" / "hl-node-115"),
    ]:
        if raw and Path(raw).is_file():
            return Path(raw)
    return None


class ActionWireI3912Wave1Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import verify_packets  # type: ignore

        manifest_path = PACKET_DIR / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest_path)
        self.assertEqual(len(entries), 11)
        for expected_sha, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest entry: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"SHA-256 mismatch for {rel}")
            if rel.endswith((".rs", ".py", ".md", ".json", ".log", ".toml")):
                text = p.read_text(encoding="utf-8")
                self.assertNotIn("/home/", text, f"Local home path leaked in {rel}")
        for rs_rel in ("wire/src/lib.rs", "driver/src/main.rs"):
            src = (PACKET_DIR / rs_rel).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src)

    def test_records_schema_and_bodies(self) -> None:
        records_doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(records_doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(bodies), 482)
        self.assertEqual(
            hashlib.sha256(bodies).hexdigest(), records_doc["bodies_sha256"]
        )
        self.assertEqual(records_doc["total_windows"], 1)
        self.assertEqual(records_doc["total_bytes"], 482)
        self.assertEqual(records_doc["total_raw_equal_bytes"], 444)
        self.assertEqual(records_doc["total_relocations"], 10)
        self.assertEqual(records_doc["total_non_relocation_diffs"], 0)
        self.assertTrue(records_doc["deterministic_double_build"])
        self.assertEqual(len(records_doc["source_negative_controls"]), 3)
        self.assertEqual(len(records_doc["binary_mutation_controls"]), 4)

        rec = records_doc["records"][0]
        self.assertEqual(rec["id"], "node115-i3912-action-wire-order-status-collect-3d72170")
        self.assertEqual(rec["component"], "action-wire")
        self.assertEqual(rec["start"], 0x3D72170)
        self.assertEqual(rec["end"], 0x3D72352)
        self.assertIsInstance(rec["start"], int)
        self.assertIsInstance(rec["end"], int)
        self.assertEqual(rec["source_offset"], 0)
        self.assertEqual(rec["source_length"], 482)
        self.assertEqual(rec["non_relocation_diffs"], 0)
        self.assertTrue(rec["relocation_qualified"])
        self.assertEqual(len(rec["relocations"]), 10)
        for rel in rec["relocations"]:
            self.assertIsInstance(rel["kind"], int)
            self.assertEqual(rel["width"], 4)
            self.assertIsInstance(rel["addend"], int)
            self.assertTrue(str(rel["node_target"]).startswith("0x"))

    def test_zero_overlap_against_live_registry(self) -> None:
        reg_path = ROOT / "research" / "byte-windows.json"
        if not reg_path.is_file():
            self.skipTest("byte-windows.json not present")
        doc = json.loads(reg_path.read_text(encoding="utf-8"))
        windows = list(doc.get("windows", []))
        for shard_rel in doc.get("shards", []):
            sp = ROOT / shard_rel
            if sp.is_file():
                sdoc = json.loads(sp.read_text(encoding="utf-8"))
                windows.extend(sdoc.get("windows", []))
        self.assertGreater(len(windows), 100000)
        start, end = 0x3D72170, 0x3D72352
        for w in windows:
            if w.get("id") == "node115-i3912-action-wire-order-status-collect-3d72170":
                continue
            ws = int(w["start"], 0) if isinstance(w["start"], str) else int(w["start"])
            we = int(w["end"], 0) if isinstance(w["end"], str) else int(w["end"])
            self.assertFalse(
                ws < end and we > start,
                f"Overlap with {w.get('id')} [{hex(ws)}..{hex(we)}]",
            )

    def test_live_rebuild_and_negative_controls(self) -> None:
        node = _find_node115()
        if node is None:
            self.skipTest("hl-node-115 binary not present on this host")
        env = os.environ.copy()
        env["HL_NODE_115"] = str(node)
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET_DIR / "verify.py")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        self.assertIn("PASS: node115-i3912-action-wire-order-status-collect-3d72170", res.stdout)


if __name__ == "__main__":
    unittest.main()
