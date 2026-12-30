"""Tests for RE-010 (#3924) action-dispatch independent GOT/PLT/.rodata/peer-FDE placements (node #115)."""

from __future__ import annotations

import copy
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-010-i3924-action-dispatch-got-peer-placements"
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
COMPARISON_PATH = PACKET_DIR / "linked-comparison.json"
CODE_PATH = PACKET_DIR / "linked-code.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ActionDispatchGotPeerPlacements115Tests(unittest.TestCase):
    def test_manifest_sha256_valid(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3924-action-dispatch-got-peer-placements/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'linked-code.bin', 'linked-comparison.json', 'offline.log', 'rebuild.py'])
        proc = subprocess.run(
            ["sha256sum", "-c", str(MANIFEST_PATH)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_linked_comparison_reversals_and_controls(self) -> None:
        comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"), object_pairs_hook=bp.unique_object)
        self.assertEqual(comp["target_binary"]["sha256"], TARGET_SHA256)
        self.assertFalse(comp["toolchain"]["captured_binary_executed"])

        code = CODE_PATH.read_bytes()
        self.assertEqual(bp.digest(code), comp["linked_code"]["sha256"])
        self.assertEqual(len(code), comp["linked_code"]["size"])

        blob = BINARY_PATH.read_bytes()
        self.assertEqual(bp.digest(blob), TARGET_SHA256)
        secs = {s["name"]: s for s in sections(blob)}
        text = secs[".text"]

        sm = comp["summary"]
        self.assertEqual(sm["windows_upgraded"], 85)
        self.assertEqual(sm["relocations_placed"], 685)
        self.assertEqual(sm["relocations_residual"], 564)
        self.assertEqual(sm["raw_equal_bytes_gain"], 2569)
        self.assertEqual(sm["raw_equal_windows_after"], 1)

        records = comp["records"]
        self.assertEqual(len(records), 85)

        seen_intervals = []
        for rec in records:
            start, end = rec["start"], rec["end"]
            length = end - start
            self.assertEqual(length, rec["length"])
            seen_intervals.append((start, end))

            placed = code[rec["source_offset"] : rec["source_offset"] + length]
            self.assertEqual(bp.digest(placed), rec["source_body_sha256"])

            t_off = text["offset"] + (start - text["address"])
            target = blob[t_off : t_off + length]
            self.assertEqual(bp.digest(target), rec["target_body_sha256"])

            res = bp.compare(placed, target, rec["relocations"])
            self.assertTrue(res["relocation_qualified"], f"Failed compare for {rec['id']}")
            self.assertEqual(res["raw_equal"], rec["raw_equal"])
            self.assertEqual(res["raw_equal_bytes"], rec["raw_equal_after"])
            if rec["residual_count"] == 0:
                self.assertTrue(res["raw_equal"], f"Expected 100% raw-equal for {rec['id']}")

            # Negative control: +8 byte displacement shift on every placed slot MUST fail
            for pl in rec["placements"]:
                off = pl["offset"]
                dest = int(pl["destination_va"], 16)
                disp = dest + pl["addend"] - (start + off)
                self.assertEqual(placed[off : off + 4], struct.pack("<i", disp))
                shifted = bytearray(placed)
                shifted[off : off + 4] = struct.pack("<i", disp + 8)
                bad = bp.compare(bytes(shifted), target, rec["relocations"])
                self.assertFalse(bad["relocation_qualified"], f"Shift control passed for {rec['id']} +{off}")

            # Negative control: single-bit target corruption MUST fail
            bad_tgt = bytearray(target)
            bad_tgt[0] ^= 1
            self.assertFalse(bp.compare(placed, bytes(bad_tgt), rec["relocations"])["relocation_qualified"])

            # Reversal: zeroing placed slots recovers original unplaced compiler body digest
            rev = bytearray(placed)
            for pl in rec["placements"]:
                rev[pl["offset"] : pl["offset"] + 4] = b"\x00\x00\x00\x00"
            self.assertEqual(bp.digest(bytes(rev)), rec["original_body_sha256"])

        seen_intervals.sort()
        for (_, prev_end), (next_start, _) in zip(seen_intervals, seen_intervals[1:]):
            self.assertLessEqual(prev_end, next_start)


if __name__ == "__main__":
    unittest.main()
