#!/usr/bin/env python3
"""Tests for RE-005-i3907-serialization-drop-and-vec-decode-wave1 (9 new node #115 serialization FDEs, +1,856 B)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-005-i3907-serialization-drop-and-vec-decode-wave1"
REL_BODIES = "research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/bodies.bin"
REL_RECORDS = "research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/records.json"
EXPECTED_TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _as_int(v: int | str) -> int:
    return v if isinstance(v, int) else int(v, 16)


def _windows_from_records(doc: dict) -> list[dict]:
    out = []
    for idx, rec in enumerate(doc["records"]):
        out.append({
            "id": rec["id"],
            "label": rec["label"],
            "component": "serialization",
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": REL_BODIES,
                "encoding": "binary",
                "offset": rec["source_offset"],
                "length": rec["length"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": (
                "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                "-C opt-level=3 -C overflow-checks=yes -C lto=thin clean-room serialization rebuild"
            ),
            "evidence": REL_RECORDS,
            "relocations": {"path": REL_RECORDS, "pointer": ["records", idx, "relocations"]},
        })
    return out


class SerializationDropAndVecDecodeWave1Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 10)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3907-serialization-drop-and-vec-decode-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'README.md', 'app_cgu1.rs', 'app_cgu2.rs', 'app_dec633.rs', 'bincode_fork.rs', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'types_crate.rs'])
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
        for name in ("bincode_fork.rs", "types_crate.rs", "app_cgu2.rs", "app_cgu1.rs", "app_dec633.rs"):
            src = (PACKET / name).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src, name)

    def test_verify_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--self-test"],
            cwd=str(ROOT),
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertIn("PASS: 9/9 FDEs verified (1856 B", proc.stdout)
        self.assertIn("4/9 100% raw-equal", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("9 truncations rejected", proc.stdout)
        self.assertIn("9 +4B shifts rejected", proc.stdout)
        self.assertIn("9 1-bit flips rejected", proc.stdout)

    def test_staged_byte_progress_coverage_and_disjointness(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target"]["sha256"], EXPECTED_TARGET_SHA256)
        self.assertEqual(len(doc["records"]), 9)
        self.assertEqual(doc["summary"]["total_bytes"], 1856)
        self.assertEqual(doc["summary"]["raw_equal_windows"], 4)
        self.assertEqual(doc["summary"]["non_relocation_differences"], 0)

        bw = byte_progress.load_registry(ROOT)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        new_ids = {r["id"] for r in doc["records"]}
        existing_ids = {w["id"] for w in bw["windows"]}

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

        if new_ids.issubset(existing_ids):
            ser_bw = {k: v for k, v in bw.items() if k != "shards"}
            ser_bw["windows"] = [w for w in bw["windows"] if w.get("component") == "serialization"]
            ser_bw["evidence_sha256"] = _filter_evidence(bw.get("evidence_sha256", {}), ser_bw["windows"])
            staged_dir = ROOT / "work" / "i3907"
            staged_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
            ) as tmp:
                json.dump(ser_bw, tmp)
                tmp.flush()
                cov = byte_progress.load_coverage(ROOT, str(Path(tmp.name).relative_to(ROOT)), comps)
        else:
            self.assertTrue(new_ids.isdisjoint(existing_ids), "partially merged packet")
            others = [(_as_int(w["start"]), _as_int(w["end"]), w["id"]) for w in bw["windows"]]
            for rec in doc["records"]:
                for s, e, oid in others:
                    self.assertFalse(
                        rec["start"] < e and s < rec["end"],
                        f"{rec['id']} overlaps {oid}",
                    )
            ser_bw = {k: v for k, v in bw.items() if k != "shards"}
            ser_bw["windows"] = [w for w in bw["windows"] if w.get("component") == "serialization"]
            ser_bw["evidence_sha256"] = _filter_evidence(bw.get("evidence_sha256", {}), ser_bw["windows"])
            ser_bw["evidence_sha256"][REL_BODIES] = doc["bodies_sha256"]
            ser_bw["evidence_sha256"][REL_RECORDS] = hashlib.sha256(
                (PACKET / "records.json").read_bytes()
            ).hexdigest()
            ser_bw["windows"].extend(_windows_from_records(doc))
            staged_dir = ROOT / "work" / "i3907"
            staged_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
            ) as tmp:
                json.dump(ser_bw, tmp)
                tmp.flush()
                cov = byte_progress.load_coverage(ROOT, str(Path(tmp.name).relative_to(ROOT)), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        raw_eq_count = 0
        for rec in doc["records"]:
            row = by_id[rec["id"]]
            self.assertEqual(row["component"], "serialization")
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["length"])
            self.assertGreaterEqual(row["raw_equal_bytes"], rec["raw_equal_bytes"])
            if row["raw_equal_bytes"] == row["bytes"]:
                raw_eq_count += 1
        self.assertGreaterEqual(raw_eq_count, 4)


if __name__ == "__main__":
    unittest.main()
