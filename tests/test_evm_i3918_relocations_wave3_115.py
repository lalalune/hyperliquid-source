#!/usr/bin/env python3
"""Offline verification tests for RE-011-i3918-evm-relocations-wave3 (evm, #3918)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_ID = "RE-011-i3918-evm-relocations-wave3"
PACKET_DIR = REPO_ROOT / "research" / "work-items" / PACKET_ID
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def find_target_binary() -> Path | None:
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        env_bin = os.environ.get(var)
        if env_bin and Path(env_bin).is_file():
            return Path(env_bin)
    for rel in ("artifacts/node/115/hl-node", "artifacts/hl-node-115", "work/hl-node-115"):
        p = REPO_ROOT / rel
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    return None


class TestEvmI3918RelocationsWave3_115(unittest.TestCase):
    def test_01_manifest_and_schema(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-relocations-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['comparison.json', 'evidence.md', 'placed.bin', 'rebuild.py', 'specs.json'])
        manifest = (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        entries = [ln.strip().split("  ", 1) for ln in manifest if ln.strip()]
        self.assertGreaterEqual(len(entries), 5)
        for digest, rel in entries:
            self.assertNotIn("__pycache__", rel)
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["packet_id"], PACKET_ID)
        self.assertEqual(comp["target_sha256"], TARGET_SHA256)
        self.assertEqual(comp["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(comp["zero_peeking"]["witness_target_overlap"], 0)
        self.assertEqual(comp["summary"]["mismatches"], 0)
        self.assertEqual(comp["summary"]["non_relocation_diffs"], 0)
        self.assertGreater(comp["summary"]["raw_equal_gain_bytes"], 0)
        self.assertEqual(len(comp["negative_controls"]), 5)

        placed = (PACKET_DIR / "placed.bin").read_bytes()
        self.assertEqual(hashlib.sha256(placed).hexdigest(), comp["summary"]["placed_bin_sha256"])

        for rec in comp["records"]:
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertIsInstance(rec["length"], int)
            self.assertIsInstance(rec["source_offset"], int)
            self.assertEqual(rec["end"] - rec["start"], rec["length"])
            body = placed[rec["source_offset"] : rec["source_offset"] + rec["length"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            for r in rec["relocations"]:
                self.assertIsInstance(r["kind"], int)
                self.assertIsInstance(r["type"], int)
                self.assertEqual(r["kind"], r["type"])
                self.assertEqual(r["width"], 4)

    def test_02_specs_zero_peeking_invariants(self) -> None:
        specs = json.loads((PACKET_DIR / "specs.json").read_text(encoding="utf-8"))
        target_vas = {int(t["start"]) for t in specs["targets"]}
        witness_vas = {
            int(ws["start"])
            for rinfo in specs["rules"].values()
            for ws in rinfo.get("witnesses", [])
        }
        self.assertTrue(witness_vas.isdisjoint(target_vas))
        self.assertGreater(len(target_vas), 0)

    def test_03_deterministic_rebuild_and_controls(self) -> None:
        bin_path = find_target_binary()
        if bin_path is None:
            self.skipTest("hl-node-115 binary not available")
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(PACKET_DIR / "rebuild.py"),
                "--binary",
                str(bin_path),
                "--check",
                "--double-build",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn(f"PASS {PACKET_ID}", res.stdout)

    def test_04_registry_disjoint_and_post_promotion_ready(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "tools"))
        import byte_progress  # noqa: E402

        reg = byte_progress.load_registry(REPO_ROOT)
        spans = {
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
            ): w.get("component")
            for w in reg.get("windows", [])
        }
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        for rec in comp["records"]:
            span = (int(rec["start"]), int(rec["end"]))
            self.assertIn(span, spans, f"Missing span 0x{span[0]:x}..0x{span[1]:x} in registry")
            self.assertEqual(spans[span], "evm")


if __name__ == "__main__":
    unittest.main()
