#!/usr/bin/env python3
"""Verification tests for RE-010-i3919-exchange-remaining-relocations (Issue #3919, Batch 2)."""
from __future__ import annotations

from replaced_rows import owner_moved

import copy
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-010-i3919-exchange-remaining-relocations"
PACKET_REL = "research/work-items/RE-010-i3919-exchange-remaining-relocations"
BATCH1_REL = "research/work-items/RE-010-i3919-exchange-rodata-got-placements"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(PACKET_DIR))

import byte_progress as bp  # noqa: E402
import rebuild  # noqa: E402
import verify_packets  # noqa: E402


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ExchangeRemainingRelocations115Tests(unittest.TestCase):
    def test_manifest_and_metadata(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-remaining-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 5)
        for digest, rel in entries:
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["target"]["sha256"], TARGET_SHA256)
        self.assertEqual(comp["component"], "exchange")
        self.assertEqual(comp["issue"], 3919)
        s = comp["summary"]
        self.assertEqual(s["total_eligible_exchange_windows_scanned"], 139)
        self.assertEqual(s["upgraded_windows"], 103)
        self.assertEqual(s["full_raw_equal_windows"], 57)
        self.assertEqual(s["accepted_relocations"], 278)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_byte_gain"], 1081)
        self.assertEqual(s["negative_controls"]["plus8_shift_failed"], 278)
        self.assertEqual(s["negative_controls"]["one_bit_flip_failed"], 103)
        self.assertEqual(s["negative_controls"]["reversibility_verified"], 103)

    def test_historical_display_is_neither_witness_nor_placement(self) -> None:
        from fde_extents import eh_frame_records

        registry = bp.load_registry(REPO_ROOT)
        scan, witnesses = rebuild.historical_scan(registry["windows"])
        self.assertEqual(len(scan), 139)
        # A recorded owner move may have taken a window from exchange since.
        self.assertEqual(sum(w["component"] == "exchange" or owner_moved({**w, "component": "exchange"}, w)
                             for w in scan), 138)
        display, = (w for w in scan if w["id"] == rebuild.SHARD_DISPLAY_ID)
        self.assertEqual(display["component"], "storage")
        self.assertFalse(any(w["start"] == display["start"] for w in witnesses))

        other = [w for w in scan if w is not display]
        with self.assertRaises(ValueError):
            rebuild.historical_scan(other)
        for change in (
            {"component": "exchange"}, {"label": "unrelated owner"}, {"start": display["start"] + 1},
            {"source": {**display["source"], "offset": 899}},
            {"relocations": {**display["relocations"], "pointer": ["records", 6, "relocations"]}},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                rebuild.historical_scan(other + [{**display, **change}])

        blob, sections, rela = rebuild.parse_target(REPO_ROOT)
        self.assertEqual([(r["fde"], r["end"]) for r in eh_frame_records(blob)[1] if r["start"] == 0x1696DB0],
                         [(0xCC4DD4, 0x1696DFE)])
        text = sections[".text"]
        off = text["offset"] + 0x1696DB0 - text["address"]
        body = blob[off : off + 78]
        src = (REPO_ROOT / display["source"]["path"]).read_bytes()[898:976]
        record = json.loads((REPO_ROOT / display["evidence"]).read_bytes())["records"][5]
        rebuild.check_shard_display(display, record, src, body, rela)
        for index, literal in ((18, b"Rpc"), (39, b"Exchange"), (60, b"EvmState")):
            va = display["start"] + index + 4 + struct.unpack_from("<i", body, index)[0]
            ro = sections[".rodata"]
            pos = ro["offset"] + va - ro["address"]
            self.assertEqual(blob[pos : pos + len(literal)], literal)
        wrong = copy.deepcopy(record)
        wrong["relocations"][0]["offset"] += 1
        for altered, source, target, slots in (
            (wrong, src, body, rela),
            (record, bytes([src[0] ^ 1]) + src[1:], body, rela),
            (record, src, body[:-1] + bytes([body[-1] ^ 1]), rela),
            (record, src, body, {**rela, 0x64E2078: 0x1696DB8}),
            (record, src, body, {**rela, 0x64DF720: 0x167FA78}),
        ):
            with self.assertRaises(ValueError):
                rebuild.check_shard_display(display, altered, source, target, slots)

    def test_deterministic_rebuild_and_post_merge_idempotency(self) -> None:
        reg_path = REPO_ROOT / "research/byte-windows.json"
        placed, rejected, comp, delta = rebuild.run_placement(REPO_ROOT, reg_path)
        comp_bytes = (json.dumps(comp, indent=2) + "\n").encode("utf-8")

        self.assertEqual(placed, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rejected, (PACKET_DIR / "rejected.bin").read_bytes())
        self.assertEqual(comp_bytes, (PACKET_DIR / "comparison.json").read_bytes())

        # Strictly disjoint from Batch 1
        reg_doc = bp.load_registry(REPO_ROOT, "research/byte-windows.json")
        b1_ids = {
            w["id"]
            for w in reg_doc["windows"]
            if w.get("evidence", "").startswith(BATCH1_REL)
        }
        delta_ids = {w["id"] for w in delta["windows"]}
        self.assertEqual(len(delta_ids), 103)
        self.assertNotIn(rebuild.SHARD_DISPLAY_ID, delta_ids)
        self.assertTrue(all(w["component"] == "exchange" for w in delta["windows"]))
        self.assertFalse(delta_ids & b1_ids, "Batch 2 must be strictly disjoint from Batch 1")

        # Stage merged registry in a temp file and verify both load_coverage and post-merge idempotency
        staged = copy.deepcopy(reg_doc)
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for idx, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][idx] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 103)

        components = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))[
            "components"
        ]
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / "work") as td:
            staged_path = Path(td) / "byte-windows-staged.json"
            staged_path.write_text(json.dumps(staged, indent=2) + "\n", encoding="utf-8")

            cov = bp.load_coverage(REPO_ROOT, staged_path.relative_to(REPO_ROOT), components)
            ex = cov["components"]["exchange"]
            self.assertGreaterEqual(ex["windows"], 283)
            self.assertGreaterEqual(ex["raw_equal_windows"], 184)
            # Every Batch 1 and Batch 2 window is relocation-qualified. Other packets
            # may register explicitly partial exchange windows (residual differences
            # listed in their own evidence); those count in "windows" but are not
            # this packet's claim, so they are named rather than counted as qualified.
            unqualified = [
                w for w in cov["windows"]
                if w["component"] == "exchange" and "dependency" not in w and not w["relocation_qualified"]
            ]
            self.assertFalse(
                {w["id"] for w in unqualified} & (delta_ids | b1_ids),
                "Batch 1 and Batch 2 windows must all be relocation-qualified",
            )
            for w in unqualified:
                self.assertFalse(w["evidence"].startswith((BATCH1_REL, PACKET_REL)), w["id"])
            self.assertEqual(ex["relocation_qualified_windows"], ex["windows"] - len(unqualified))
            self.assertGreaterEqual(ex["raw_equal_bytes"], 51426)

            # Post-merge idempotency: running rebuild against already-merged registry reproduces exact bytes
            placed2, rejected2, comp2, _delta2 = rebuild.run_placement(REPO_ROOT, staged_path)
            self.assertEqual(placed2, placed)
            self.assertEqual(rejected2, rejected)
            self.assertEqual(
                (json.dumps(comp2, indent=2) + "\n").encode("utf-8"),
                comp_bytes,
            )


if __name__ == "__main__":
    unittest.main()
