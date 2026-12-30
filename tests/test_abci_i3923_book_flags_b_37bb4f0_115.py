#!/usr/bin/env python3
"""Tests for RE-009-i3923-abci-book-flags-b-37bb4f0 (Node #115 ABCI 0x37bb4f0 BookFlags.b field serializer)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-009-i3923-abci-book-flags-b-37bb4f0"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _find_binary() -> Path | None:
    cands = []
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        if os.environ.get(var):
            cands.append(Path(os.environ[var]))
    cands.extend([
        Path("/srv/lfs-cache/hl-node-115"),
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    return None


class TestAbciBookFlagsB37bb4f0(unittest.TestCase):
    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-book-flags-b-37bb4f0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        mp = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(mp.is_file())
        entries = verify_packets.parse_manifest(mp)
        self.assertGreaterEqual(len(entries), 10)
        for expected, rel in entries:
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing {rel}")
            self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), expected, f"SHA mismatch for {rel}")
        for rel in ("README.md", "offline.log", "records.json", "verify.py", "harness/l/src/lib.rs", "harness/b/src/main.rs"):
            txt = (PACKET_DIR / rel).read_text(encoding="utf-8")
            for forbidden in ("/home/", "/srv/", "/tmp/"):
                self.assertNotIn(forbidden, txt, f"Path leak {forbidden} in {rel}")
        self.assertIn("#![forbid(unsafe_code)]", (PACKET_DIR / "harness/l/src/lib.rs").read_text(encoding="utf-8"))
        self.assertIn("#![forbid(unsafe_code)]", (PACKET_DIR / "harness/b/src/main.rs").read_text(encoding="utf-8"))

    def test_records_schema_and_live_overlaps(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["bodies_bin_sha256"], hashlib.sha256(bodies).hexdigest())
        self.assertEqual(len(doc["records"]), 1)
        r = doc["records"][0]
        self.assertIsInstance(r["start"], int)
        self.assertIsInstance(r["end"], int)
        self.assertEqual(r["start"], 0x37BB4F0)
        self.assertEqual(r["end"], 0x37BB695)
        self.assertEqual(r["source_offset"], 0)
        self.assertEqual(r["source_length"], 421)
        self.assertEqual(r["non_relocation_diffs"], 0)
        self.assertEqual(hashlib.sha256(bodies).hexdigest(), r["source_body_sha256"])
        for rel in r["relocations"]:
            self.assertIsInstance(rel["kind"], int)
            self.assertEqual(rel["width"], 4)
        reg = byte_progress.load_registry(REPO_ROOT)
        for w in reg.get("windows", []):
            ws = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            we = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            if ws < r["end"] and r["start"] < we:
                self.assertEqual((ws, we), (r["start"], r["end"]), f"Partial overlap with {w.get('id')}")

    def test_offline_rebuild_double_build_and_controls(self) -> None:
        bp = _find_binary()
        cmd = [sys.executable, "-B", "-O", str(PACKET_DIR / "verify.py"), "--check", "--double-build"]
        if bp is not None:
            cmd.extend(["--binary", str(bp)])
        res = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"verify.py failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
