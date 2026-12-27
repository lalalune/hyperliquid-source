#!/usr/bin/env python3
"""Tests for RE-005-i3929-serialization-vec-decode (13 new node #115 serialization Vec<T> Decode FDEs, +8,214 B)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-005-i3929-serialization-vec-decode"
REL_BODIES = "research/work-items/RE-005-i3929-serialization-vec-decode/bodies.bin"
REL_RECORDS = "research/work-items/RE-005-i3929-serialization-vec-decode/records.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _windows_from_records(doc: dict) -> list[dict]:
    out = []
    for idx, rec in enumerate(doc["records"]):
        out.append({
            "id": rec["id"], "label": rec["label"], "component": "serialization", "target": "node115",
            "start": rec["start"], "end": rec["end"], "target_body_sha256": rec["target_body_sha256"],
            "source": {"path": REL_BODIES, "encoding": "binary", "offset": rec["source_offset"],
                       "length": rec["length"], "body_sha256": rec["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": ("Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                               "-C opt-level=3 -C overflow-checks=yes -C lto=thin clean-room bincode_fork rebuild"),
            "evidence": REL_RECORDS,
            "relocations": {"path": REL_RECORDS, "pointer": ["records", idx, "relocations"]},
        })
    return out


class SerializationVecDecode115Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3929-serialization-vec-decode/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'app.rs', 'bincode_fork.rs', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'types_crate.rs'])
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 8)
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            expected, rel = line.split(None, 1)
            rel = rel.strip().lstrip("*")
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), expected, rel)
        for name in ("bincode_fork.rs", "types_crate.rs", "app.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET / name).read_text(encoding="utf-8"), name)

    def test_verify_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--self-test"],
            cwd=str(ROOT), check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.assertIn("PASS: 13/13 FDEs verified (8214 B", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("13 truncations rejected", proc.stdout)

    def test_staged_byte_progress_coverage_and_disjointness(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(doc["records"]), 13)
        bw = _load_sharded_registry(ROOT)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        new_ids = {r["id"] for r in doc["records"]}
        existing_ids = {w["id"] for w in bw["windows"]}

        def as_int(v):
            return v if isinstance(v, int) else int(v, 16)

        if new_ids.issubset(existing_ids):
            # Post-merge: idempotent check only.
            cov = byte_progress.load_coverage(ROOT, "research/byte-windows.json", comps)
        else:
            self.assertTrue(new_ids.isdisjoint(existing_ids), "partially merged packet")
            others = [(as_int(w["start"]), as_int(w["end"]), w["id"]) for w in bw["windows"]]
            for rec in doc["records"]:
                for s, e, oid in others:
                    self.assertFalse(rec["start"] < e and s < rec["end"], f"{rec['id']} overlaps {oid}")
            merged = json.loads(json.dumps(bw))
            merged.setdefault("evidence_sha256", {})
            merged["evidence_sha256"][REL_BODIES] = doc["bodies_sha256"]
            merged["evidence_sha256"][REL_RECORDS] = hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest()
            merged["windows"].extend(_windows_from_records(doc))
            staged_dir = ROOT / "work" / "i5391"
            staged_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=staged_dir, delete=True,
                                             encoding="utf-8") as tmp:
                json.dump(merged, tmp)
                tmp.flush()
                cov = byte_progress.load_coverage(ROOT, str(Path(tmp.name).relative_to(ROOT)), comps)
        by_id = {w["id"]: w for w in cov["windows"]}
        for rec in doc["records"]:
            row = by_id[rec["id"]]
            self.assertEqual(row["component"], "serialization")
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["length"])


if __name__ == "__main__":
    unittest.main()
