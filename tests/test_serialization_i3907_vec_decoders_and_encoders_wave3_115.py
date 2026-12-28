#!/usr/bin/env python3
"""Tests for RE-005-i3907-serialization-vec-decoders-and-encoders-wave3 (4 FDEs / +2,459 B, 98.74% raw-equal)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-005-i3907-serialization-vec-decoders-and-encoders-wave3"
REL_DIR = "research/work-items/RE-005-i3907-serialization-vec-decoders-and-encoders-wave3"
REL_BODIES = f"{REL_DIR}/bodies.bin"
REL_RECORDS = f"{REL_DIR}/records.json"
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


class SerializationVecDecodersAndEncodersWave3Test(unittest.TestCase):
    def test_manifest_and_rust_unit_tests(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3907-serialization-vec-decoders-and-encoders-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/main.rs', 'bincode_fork/Cargo.toml', 'bincode_fork/src/lib.rs', 'bodies.bin', 'rebuild.py', 'records.json'])
        entries = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(entries), 10)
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

        with tempfile.TemporaryDirectory(prefix="hl115_ser_w3_ut_") as td:
            res = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--manifest-path",
                    str(PACKET / "Cargo.toml"),
                    "--offline",
                    "--locked",
                    "--target-dir",
                    td,
                ],
                cwd=str(ROOT),
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertIn("4 passed; 0 failed", res.stdout)

    def test_double_build_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--double-build"],
            cwd=str(ROOT),
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertIn("PASS: 4/4 serialization FDEs (2459 B, 0 non-reloc diffs", proc.stdout)
        self.assertIn("47/56 relocs placed zero-peeking", proc.stdout)
        self.assertIn("2428/2459 B raw-equal", proc.stdout)
        self.assertIn("4 trunc", proc.stdout)
        self.assertIn("4x6 shift (24)", proc.stdout)
        self.assertIn("4 bitflip", proc.stdout)
        self.assertIn("4 VA+1", proc.stdout)
        self.assertIn("4 reloc-mask", proc.stdout)
        self.assertIn("4 reversibility", proc.stdout)

    def test_staged_byte_progress_registration_and_post_promotion_safety(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target_sha256"], EXPECTED_TARGET_SHA256)
        self.assertEqual(doc["summary"]["windows"], 4)
        self.assertEqual(doc["summary"]["bytes"], 2459)
        self.assertEqual(doc["summary"]["raw_equal_bytes"], 2428)
        self.assertEqual(doc["summary"]["relocations_placed"], 47)
        self.assertEqual(doc["summary"]["relocations_remaining"], 9)
        self.assertEqual(doc["summary"]["non_relocation_differences"], 0)

        bw = byte_progress.load_registry(ROOT)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        existing_ser = [w for w in bw["windows"] if w.get("component") == "serialization"]
        existing_ids = {w["id"] for w in existing_ser}
        existing_spans = {(int(w["start"]), int(w["end"])) for w in existing_ser}

        staged_wins = list(existing_ser)
        for idx, rec in enumerate(doc["records"]):
            span = (int(rec["start"]), int(rec["end"]))
            if rec["id"] in existing_ids or span in existing_spans:
                continue
            entry = {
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
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE verified via clean-room rustc 1.95.0 ThinLTO rebuild",
                "evidence": REL_RECORDS,
            }
            if rec["relocations"]:
                entry["relocations"] = {
                    "path": REL_RECORDS,
                    "pointer": ["records", idx, "relocations"],
                }
            staged_wins.append(entry)

        st_bw = {k: v for k, v in bw.items() if k != "shards"}
        st_bw["windows"] = staged_wins
        st_bw["evidence_sha256"] = _filter_evidence(bw.get("evidence_sha256", {}), staged_wins)
        st_bw["evidence_sha256"][REL_BODIES] = doc["bodies_sha256"]
        st_bw["evidence_sha256"][REL_RECORDS] = hashlib.sha256(
            (PACKET / "records.json").read_bytes()
        ).hexdigest()

        staged_dir = ROOT / "work" / "i3907"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as fh:
            json.dump(st_bw, fh)
            fh.flush()
            cov = byte_progress.load_coverage(ROOT, str(Path(fh.name).relative_to(ROOT)), comps)

        by_span = {(int(w["start"]), int(w["end"])): w for w in cov["windows"]}
        for rec in doc["records"]:
            row = by_span[(int(rec["start"]), int(rec["end"]))]
            self.assertEqual(row["component"], "serialization")
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["size"])
            self.assertGreaterEqual(row["raw_equal_bytes"], rec["raw_equal_bytes"])


if __name__ == "__main__":
    unittest.main()
