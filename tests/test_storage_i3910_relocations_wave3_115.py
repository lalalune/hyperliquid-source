#!/usr/bin/env python3
"""Tests for RE-009-i3910-storage-relocations-wave3 (109 storage windows, 384 zero-peeking relocs, 58 raw-equal)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-009-i3910-storage-relocations-wave3"
REL_DIR = "research/work-items/RE-009-i3910-storage-relocations-wave3"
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


class StorageRelocationsWave3Test(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-relocations-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'inputs.json', 'placed.bin', 'rebuild.py'])
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 5)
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
        self.assertIn("PASS: 109/109 storage windows upgraded (26238 B, 0 mismatches", proc.stdout)
        self.assertIn("384/496 relocs placed zero-peeking", proc.stdout)
        self.assertIn("58/109 newly 100% raw-equal (17078 B)", proc.stdout)
        self.assertIn("witness_overlap=0", proc.stdout)
        self.assertIn("109 trunc", proc.stdout)
        self.assertIn("109x6 shift", proc.stdout)
        self.assertIn("109 bitflip", proc.stdout)
        self.assertIn("109 VA+1", proc.stdout)
        self.assertIn("109 reversibility", proc.stdout)

    def test_staged_byte_progress_upgrade_and_post_promotion_safety(self) -> None:
        doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target"]["sha256"], EXPECTED_TARGET_SHA256)
        self.assertEqual(doc["summary"]["window_count"], 109)
        self.assertEqual(doc["summary"]["placed_relocations"], 384)
        self.assertEqual(doc["summary"]["exact_raw_equal_windows"], 58)
        self.assertEqual(doc["summary"]["exact_raw_equal_window_bytes"], 17078)
        self.assertEqual(doc["summary"]["witness_target_overlap"], 0)

        bw = byte_progress.load_registry(ROOT)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        rec_by_id = {rec["id"]: (idx, rec) for idx, rec in enumerate(doc["records"])}

        st_bw = {k: v for k, v in bw.items() if k != "shards"}
        upgraded_wins = []
        for w in bw["windows"]:
            item = rec_by_id.get(w["id"])
            if w.get("component") != "storage" and item is None:
                continue
            if item is not None and w.get("evidence") != REL_COMPARISON:
                idx, rec = item
                nw = dict(w)
                nw["source"] = {
                    "path": REL_PLACED,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["length"],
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
            json.dump(st_bw, fh)
            fh.flush()
            cov = byte_progress.load_coverage(ROOT, str(Path(fh.name).relative_to(ROOT)), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        raw_eq_verified = 0
        for rec in doc["records"]:
            row = by_id[rec["id"]]
            # Rows re-owned by RE-009-i3910-storage-owner-audit keep this evidence; the owner is the registry one.
            self.assertEqual(row["component"], next(w for w in bw["windows"] if w["id"] == rec["id"])["component"])
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["length"])
            if rec["exact_raw_equal"]:
                self.assertTrue(row["raw_equal"], rec["id"])
                raw_eq_verified += 1
        self.assertEqual(raw_eq_verified, 58)


if __name__ == "__main__":
    unittest.main()
