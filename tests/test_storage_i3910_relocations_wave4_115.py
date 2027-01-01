#!/usr/bin/env python3
"""Tests for RE-009-i3910-storage-relocations-wave4 (193 storage windows, 1212 zero-peeking relocs, 34 newly raw-equal)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-009-i3910-storage-relocations-wave4"
REL_DIR = "research/work-items/RE-009-i3910-storage-relocations-wave4"
REL_PLACED = f"{REL_DIR}/placed.bin"
REL_COMPARISON = f"{REL_DIR}/comparison.json"
EXPECTED_TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _filter_evidence(ev: dict, wins: list[dict]) -> dict:
    used: set[str] = set()
    for w in wins:
        if isinstance(w.get("evidence"), str):
            used.add(w["evidence"])
        src = w.get("source")
        if isinstance(src, dict) and isinstance(src.get("path"), str):
            used.add(src["path"])
        rel = w.get("relocations")
        if isinstance(rel, dict) and isinstance(rel.get("path"), str):
            used.add(rel["path"])
    return {k: v for k, v in ev.items() if k in used}


class StorageRelocationsWave4Test(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(entries), 5)
        for line in manifest.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            expected, rel = line.split(None, 1)
            rel = rel.strip().lstrip("*")
            self.assertEqual(
                hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(),
                expected,
                rel,
            )

    def test_rebuild_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--self-test"],
            cwd=str(ROOT),
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertIn("PASS: 193/193 storage windows upgraded (84503 B, 0 mismatches", proc.stdout)
        self.assertIn("1212/2247 relocs placed zero-peeking, +4681 raw-eq B", proc.stdout)
        self.assertIn("34/193 newly 100% raw-equal (3550 B)", proc.stdout)
        self.assertIn("witness_overlap=0", proc.stdout)
        self.assertIn("193 trunc", proc.stdout)
        self.assertIn("193x6 shift (1158)", proc.stdout)
        self.assertIn("193 bitflip", proc.stdout)
        self.assertIn("193 VA+1", proc.stdout)
        self.assertIn("193 reversibility", proc.stdout)

    def test_staged_byte_progress_upgrade_and_post_promotion_safety(self) -> None:
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target_sha256"], EXPECTED_TARGET_SHA256)
        self.assertEqual(doc["summary"]["windows"], 193)
        self.assertEqual(doc["summary"]["bytes"], 84503)
        self.assertEqual(doc["summary"]["relocations_placed"], 1212)
        self.assertEqual(doc["summary"]["mismatches"], 0)
        self.assertEqual(doc["summary"]["raw_equal_bytes_gained"], 4681)
        self.assertEqual(doc["summary"]["full_raw_equal_windows"], 34)
        self.assertEqual(doc["summary"]["full_raw_equal_bytes"], 3550)

        sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
        from moved import restore  # some windows moved from storage to evm since
        bw = byte_progress.load_registry(ROOT)
        bw["windows"] = restore(bw["windows"])
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        rec_by_id = {rec["id"]: (idx, rec) for idx, rec in enumerate(doc["records"])}

        st_bw = {k: v for k, v in bw.items() if k != "shards"}
        upgraded_wins = []
        for w in bw["windows"]:
            item = rec_by_id.get(w["id"])
            if item is None and w.get("component") != "storage":
                continue
            if item is not None and w.get("evidence") != REL_COMPARISON:
                idx, rec = item
                nw = dict(w)
                nw["source"] = {
                    "path": REL_PLACED,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                }
                nw["evidence"] = REL_COMPARISON
                if rec["relocations"]:
                    nw["relocations"] = {
                        "path": REL_COMPARISON,
                        "pointer": ["records", idx, "relocations"],
                    }
                else:
                    nw.pop("relocations", None)
                upgraded_wins.append(nw)
            else:
                upgraded_wins.append(w)

        st_bw["windows"] = upgraded_wins
        st_bw["evidence_sha256"] = _filter_evidence(bw.get("evidence_sha256", {}), upgraded_wins)
        st_bw["evidence_sha256"][REL_PLACED] = doc["placed_sha256"]
        st_bw["evidence_sha256"][REL_COMPARISON] = hashlib.sha256(
            (PACKET / "comparison.json").read_bytes()
        ).hexdigest()

        staged_dir = ROOT / "work" / "i3910"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as fh:
            json.dump(st_bw, fh, sort_keys=True)
            fh.flush()
            cov = byte_progress.load_coverage(ROOT, str(Path(fh.name).relative_to(ROOT)), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        owner = {w["id"]: w["component"] for w in bw["windows"]}
        raw_eq_verified = 0
        for rec in doc["records"]:
            row = by_id[rec["id"]]
            self.assertEqual(row["component"], owner[rec["id"]])
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["size"])
            if rec["raw_equal"]:
                self.assertTrue(row["raw_equal"], rec["id"])
                raw_eq_verified += 1
        self.assertEqual(raw_eq_verified, 34)


if __name__ == "__main__":
    unittest.main()
