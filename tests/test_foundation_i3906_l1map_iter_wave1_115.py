"""Verification suite for RE-001-i3906-foundation-l1map-iter-wave1 (node #115)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3906-foundation-l1map-iter-wave1"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestFoundationL1MapIterWave1(unittest.TestCase):
    def test_manifest_and_records_schema(self) -> None:
        manifest_lines = [
            line.strip()
            for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-l1map-iter-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'records.json', 'verify.py'])
        self.assertGreaterEqual(len(manifest_lines), 7)
        listed = set()
        for line in manifest_lines:
            digest, rel = line.split("  ", 1)
            listed.add(rel)
            p = PKT / rel
            self.assertTrue(p.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, f"hash mismatch for {rel}")
        for required in (
            "README.md",
            "verify.py",
            "bodies.bin",
            "records.json",
            "crate/Cargo.toml",
            "crate/Cargo.lock",
            "crate/src/lib.rs",
        ):
            self.assertIn(required, listed)

        raw_text = (PKT / "records.json").read_text(encoding="utf-8")
        for forbidden in ("/home/", "/srv/", "/tmp/", "python_version", "hostname"):
            self.assertNotIn(forbidden, raw_text)

        data = json.loads(raw_text)
        self.assertEqual(data["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        totals = data["totals"]
        self.assertEqual(totals["functions"], 32)
        self.assertEqual(totals["bytes"], 17832)
        self.assertEqual(totals["raw_equal_functions"], 30)
        self.assertEqual(totals["raw_equal_bytes"], 17824)
        self.assertEqual(totals["non_reloc_diffs"], 0)
        self.assertEqual(totals["placed_relocations"], 120)
        self.assertEqual(totals["surviving_relocations"], 2)

        bodies = (PKT / "bodies.bin").read_bytes()
        self.assertEqual(hashlib.sha256(bodies).hexdigest(), data["bodies_sha256"])

        recs = data["records"]
        self.assertEqual(len(recs), 32)
        target_spans = [(r["start"], r["end"]) for r in recs]
        for r in recs:
            self.assertEqual(r["component"], "foundation")
            self.assertEqual(r["end"] - r["start"], r["length"])
            chunk = bodies[r["source_offset"] : r["source_offset"] + r["length"]]
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), r["source_body_sha256"])
            if r["raw_equal"]:
                self.assertEqual(r["source_body_sha256"], r["target_body_sha256"])
                self.assertEqual(r["relocations"], [])

        # Confirm strict disjointness between held-out witnesses and target spans.
        witness_entries = [data["witnesses"]["panic_nounwind_got"]] + list(
            data["witnesses"]["cgu_location_anchors"].values()
        )
        for w in witness_entries:
            w0 = int(w["witness_start"], 16)
            w1 = int(w["witness_end"], 16)
            for t0, t1 in target_spans:
                self.assertTrue(w1 <= t0 or w0 >= t1, f"witness overlaps target 0x{t0:x}")

    def test_live_double_build_and_rust_unit_tests(self) -> None:
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="l1map_iter_w1_cargo_", dir=str(ROOT / "work")) as tdir:
            res_cargo = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--manifest-path",
                    str(PKT / "crate/Cargo.toml"),
                    "--offline",
                    "--locked",
                    "--target-dir",
                    tdir,
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("test result: ok. 3 passed; 0 failed", res_cargo.stdout)

        res_ver = subprocess.run(
            [sys.executable, "-O", "-B", str(PKT / "verify.py"), "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 32 FDEs / 17832 B (30/32 100% raw-equal = 17824/17832 B", res_ver.stdout)

    def test_post_promotion_safe_byte_progress_staging(self) -> None:
        data = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        recs = data["records"]

        reg = byte_progress.load_registry(ROOT)
        existing_windows = reg.get("windows", [])
        existing_spans = {(w["start"], w["end"]): w for w in existing_windows}

        for r in recs:
            s, e = r["start"], r["end"]
            if (s, e) in existing_spans:
                continue
            for es, ee in existing_spans:
                self.assertTrue(e <= es or s >= ee, f"partial overlap with existing 0x{es:x}..0x{ee:x}")

        pkt_rel = "research/work-items/RE-001-i3906-foundation-l1map-iter-wave1/records.json"
        bodies_rel = "research/work-items/RE-001-i3906-foundation-l1map-iter-wave1/bodies.bin"

        staged_windows = []
        for idx, r in enumerate(recs):
            entry = {
                "id": r["id"],
                "label": r["label"],
                "component": "foundation",
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": bodies_rel,
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "body_sha256": r["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 base/src/l1_map iterator rebuild",
                "evidence": pkt_rel,
            }
            if r["relocations"]:
                entry["relocations"] = {
                    "path": pkt_rel,
                    "pointer": ["records", idx, "relocations"],
                }
            staged_windows.append(entry)

        staged = {
            "schema_version": reg.get("schema_version", 1),
            "targets": reg["targets"],
            "windows": staged_windows,
            "evidence_sha256": {
                pkt_rel: hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
                bodies_rel: hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest(),
            },
        }
        comp_doc = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))
        components = comp_doc["components"]
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="s1f_l1iter_stage_", dir=str(work_dir)) as td:
            reg_path = pathlib.Path(td) / "byte-windows.json"
            reg_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, reg_path, components)
            f_entry = cov["components"]["foundation"]
            self.assertEqual(f_entry["windows"], 32)
            self.assertEqual(f_entry["bytes"], 17832)
            self.assertEqual(f_entry["raw_equal_windows"], 30)
            self.assertEqual(f_entry["raw_equal_bytes"], 17824)


if __name__ == "__main__":
    unittest.main()
