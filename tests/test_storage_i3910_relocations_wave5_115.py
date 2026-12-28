#!/usr/bin/env python3
"""Tests for RE-009-i3910-storage-relocations-wave5 (hl-node #115, Refs #3910)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-relocations-wave5"
TARGET = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("wave5_storage_rebuild", PACKET / "rebuild.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load rebuild.py spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStorageRelocationsWave5(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-relocations-wave5/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py'])
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 4)
        for line in lines:
            expected, rel = line.split(None, 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing manifest file {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")

    def test_zero_peeking_check_and_stage(self) -> None:
        mod = _load_rebuild()
        placed_bytes, summary = mod.check_committed(ROOT)
        self.assertEqual(summary["target_sha256"], mod.TARGET_SHA256)
        self.assertEqual(summary["component"], "storage")
        self.assertEqual(summary["upgraded_windows"], 50)
        self.assertEqual(summary["placed_relocations"], 289)
        self.assertEqual(summary["proposed_relocations"], 289)
        self.assertEqual(summary["rejected_relocations"], 0)
        self.assertEqual(summary["raw_gain_bytes"], 1104)
        self.assertEqual(summary["newly_100_percent_raw_equal_windows"], 2)
        self.assertEqual(len(placed_bytes), summary["placed_bin_bytes"])
        self.assertEqual(sum(r["placed_count"] for r in summary["records"]), 289)
        self.assertEqual(sum(summary["oracle_counts"].values()), 289)
        for rec in summary["records"]:
            for sr in rec["surviving_relocations"]:
                self.assertEqual(sr.get("width"), 4, f"missing width=4 at {rec['start']}")
        st = mod.stage_check(ROOT, placed_bytes, summary)
        self.assertEqual(st, {"patched": 50, "verified": 50})

    def test_negative_control_bitflip_and_storage_witness_rejected(self) -> None:
        mod = _load_rebuild()
        summary = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        placed_bytes = (PACKET / "placed.bin").read_bytes()
        blob = TARGET.read_bytes()
        smap = {s["name"]: s for s in sections(blob)}

        # 1) Mutating one placed relocation byte must fail byte_progress.compare
        rec0 = summary["records"][0]
        s, e = int(rec0["start"], 16), int(rec0["end"], 16)
        tgt = mod._read_va(blob, smap, s, e - s)
        src = bytearray(placed_bytes[rec0["source_offset"] : rec0["source_offset"] + rec0["source_length"]])
        self.assertTrue(bp.compare(bytes(src), tgt, rec0["surviving_relocations"])["relocation_qualified"])
        src[rec0["placed_relocations"][0]["offset"]] ^= 0x01
        self.assertFalse(bp.compare(bytes(src), tgt, rec0["surviving_relocations"])["relocation_qualified"])

        # 2) Every witness anchor must be strictly disjoint from storage
        s_ranges = [(int(r["start"], 16), int(r["end"], 16)) for r in summary["records"]]
        for group in ("sym", "tmpl"):
            for key, anc in summary["witness_anchors"][group].items():
                self.assertNotEqual(anc["component"], "storage", f"storage anchor leaked: {key}")
                ws, we = int(anc["start"], 16), int(anc["end"], 16)
                for ts, te in s_ranges:
                    self.assertTrue(we <= ts or ws >= te, f"overlapping witness {key}")
        for key, anc in summary["witness_anchors"]["reg_fn"].items():
            self.assertNotEqual(anc["component"], "storage", f"storage reg_fn anchor leaked: {key}")
            ws = int(anc["start"], 16)
            for ts, te in s_ranges:
                self.assertFalse(ts <= ws < te, f"overlapping reg_fn witness {key}")


if __name__ == "__main__":
    unittest.main()
