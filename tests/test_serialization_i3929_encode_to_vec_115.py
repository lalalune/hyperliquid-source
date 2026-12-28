"""Offline verification and staged registry coverage tests for RE-005-i3929-serialization-encode-to-vec-and-u8x20."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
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
PACKET = ROOT / "research" / "work-items" / "RE-005-i3929-serialization-encode-to-vec-and-u8x20"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("re005_i3929_enc2vec", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerializationEncodeToVec115Tests(unittest.TestCase):
    def test_manifest_sha256_valid(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'app.rs', 'bincode_fork.rs', 'bodies.bin', 'caller_a.rs', 'offline.log', 'rebuild.py', 'records.json'])
        self.assertTrue(manifest.is_file())
        entries = [line.strip() for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(entries), 7)
        for line in entries:
            expected, rel = line.split(None, 1)
            rel = rel.lstrip("*")
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"manifest mismatch for {rel}")

    def test_verify_and_negative_controls(self):
        mod = _load_rebuild()
        summary = mod.verify(self_test=True)
        self.assertEqual(summary["matched_fdes"], 7)
        self.assertEqual(summary["matched_bytes"], 2075)
        self.assertEqual(summary["relocation_count"], 49)
        self.assertEqual(summary["bit_flips_rejected"], 2075 - 49 * 4)
        self.assertEqual(summary["reloc_shifts_rejected"], 49)
        self.assertEqual(summary["truncations_rejected"], 7)

    def test_staged_byte_progress_coverage_with_new_windows(self):
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        bw_orig = _load_sharded_registry(ROOT)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

        existing_ids = {w["id"] for w in bw_orig["windows"]}
        new_ids = {r["id"] for r in doc["records"]}

        existing_spans = {(w["start"], w["end"]) for w in bw_orig["windows"] if w.get("target") == "node115"}
        registered = all(
            r["id"] in existing_ids or (r["start"], r["end"]) in existing_spans
            for r in doc["records"]
        )
        if registered:
            cov = byte_progress.load_coverage(ROOT, "research/byte-windows.json", comps)
            ser = [w for w in cov["windows"] if w["component"] == "serialization"]
            self.assertGreaterEqual(len(ser), 69)
            by_start = {w["start"]: w for w in ser}
            for rec in doc["records"]:
                row = by_start[rec["start"]]
                self.assertEqual(row["end"], rec["end"])
                self.assertEqual(row["non_relocation_difference_offsets"], [])
            return

        # Pre-merge staging check: merge records into a temp copy inside work/i5391/
        staged_dir = ROOT / "work" / "i5391"
        staged_dir.mkdir(parents=True, exist_ok=True)
        merged = json.loads(json.dumps(bw_orig))
        merged["evidence_sha256"][
            "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/bodies.bin"
        ] = doc["bodies_sha256"]
        merged["evidence_sha256"][
            "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/records.json"
        ] = hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest()
        new_spans = [(rec["start"], rec["end"]) for rec in doc["records"]]
        merged["windows"] = [
            w for w in merged["windows"]
            if not any(w["start"] < ne and ns < w["end"] for ns, ne in new_spans)
        ]
        for idx, rec in enumerate(doc["records"]):
            merged["windows"].append({
                "id": rec["id"],
                "label": rec["label"],
                "component": "serialization",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/bodies.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                    "-C opt-level=3 -C overflow-checks=yes clean-room bincode_fork rebuild"
                ),
                "evidence": "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/records.json",
                "relocations": {
                    "path": "research/work-items/RE-005-i3929-serialization-encode-to-vec-and-u8x20/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            })
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(merged, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(ROOT)
            cov = byte_progress.load_coverage(ROOT, str(rel_tmp), comps)
        by_id = {w["id"]: w for w in cov["windows"]}
        for rec in doc["records"]:
            row = by_id[rec["id"]]
            self.assertEqual(row["component"], "serialization")
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], rec["length"])


if __name__ == "__main__":
    unittest.main()
