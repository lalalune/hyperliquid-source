#!/usr/bin/env python3
"""Tests for RE-010-i3914-l1-shared-relocations-wave3 (strictly zero-peeking node #115 relocation promotion)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-010-i3914-l1-shared-relocations-wave3"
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


class TestRelocationsWave3(unittest.TestCase):
    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3914-l1-shared-relocations-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['comparison.json', 'evidence.md', 'placed.bin', 'rebuild.py', 'specs.json'])
        mp = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(mp.is_file())
        entries = verify_packets.parse_manifest(mp)
        self.assertEqual(len(entries), 5)
        for expected, rel in entries:
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA mismatch for {rel}")
        for name in ("evidence.md", "specs.json", "comparison.json"):
            txt = (PACKET_DIR / name).read_text(encoding="utf-8")
            for forbidden in ("/home/", "/srv/", "/tmp/"):
                self.assertNotIn(forbidden, txt, f"Path leak {forbidden} in {name}")
        rb_txt = (PACKET_DIR / "rebuild.py").read_text(encoding="utf-8")
        for forbidden in ("/home/", "/tmp/"):
            self.assertNotIn(forbidden, rb_txt, f"Path leak {forbidden} in rebuild.py")

    def test_comparison_schema_and_zero_peeking_invariants(self) -> None:
        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed = (PACKET_DIR / "placed.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(doc["zero_peeking"]["witness_target_overlap"], 0)
        s = doc["summary"]
        self.assertEqual(s["mismatches"], 0)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(s["placed_bin_sha256"], hashlib.sha256(placed).hexdigest())
        self.assertEqual(len(doc["negative_controls"]), 5)
        for r in doc["records"]:
            self.assertIsInstance(r["start"], int)
            self.assertIsInstance(r["end"], int)
            self.assertEqual(r["source_length"], r["end"] - r["start"])
            chunk = placed[r["source_offset"] : r["source_offset"] + r["source_length"]]
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), r["source_body_sha256"])
            for rel in r["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertEqual(rel["width"], 4)

    def test_live_rebuild_double_build_and_negative_controls(self) -> None:
        bp = _find_binary()
        if bp is None:
            self.skipTest("hl-node-115 binary not present locally")
        r = subprocess.run(
            [sys.executable, str(PACKET_DIR / "rebuild.py"), "--check", "--double-build", "--binary", str(bp)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"rebuild.py failed:\n{r.stdout}\n{r.stderr}")

    def test_staged_byte_progress_coverage_compatible(self) -> None:
        bp = _find_binary()
        if bp is None:
            self.skipTest("hl-node-115 binary not present locally")
        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed = (PACKET_DIR / "placed.bin").read_bytes()
        elf = bp.read_bytes()
        e_shoff = int.from_bytes(elf[40:48], "little")
        e_shentsize = int.from_bytes(elf[58:60], "little")
        e_shnum = int.from_bytes(elf[60:62], "little")
        e_shstrndx = int.from_bytes(elf[62:64], "little")
        shstr_off = int.from_bytes(elf[e_shoff + e_shstrndx * e_shentsize + 24 : e_shoff + e_shstrndx * e_shentsize + 32], "little")
        text_va = text_off = 0
        for i in range(e_shnum):
            sh = e_shoff + i * e_shentsize
            nm_off = int.from_bytes(elf[sh : sh + 4], "little")
            end = elf.index(b"\x00", shstr_off + nm_off)
            if elf[shstr_off + nm_off : end] == b".text":
                text_va = int.from_bytes(elf[sh + 16 : sh + 24], "little")
                text_off = int.from_bytes(elf[sh + 24 : sh + 32], "little")
                break
        for r in doc["records"][:25]:
            s, e = r["start"], r["end"]
            pb = placed[r["source_offset"] : r["source_offset"] + r["source_length"]]
            tb = elf[text_off + (s - text_va) : text_off + (e - text_va)]
            res = byte_progress.compare(pb, tb, r["relocations"])
            self.assertEqual(len(res["non_relocation_difference_offsets"]), 0)
            self.assertTrue(res["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
