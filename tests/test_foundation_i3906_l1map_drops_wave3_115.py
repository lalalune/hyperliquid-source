#!/usr/bin/env python3
"""Regression & post-promotion-safe verification for RE-001-i3906-foundation-l1map-drops-wave3 (#3906)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-l1map-drops-wave3"
RESULT_PATH = PACKET_DIR / "verify_result.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
VERIFY_PY = PACKET_DIR / "verify.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RELOC_KINDS = {2, 4, 9, 41, 42}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestFoundationI3906L1MapDropsWave3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = json.loads(RESULT_PATH.read_text(encoding="utf-8"))
        cls.bodies = BODIES_PATH.read_bytes()

    def test_manifest_and_packet_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-l1map-drops-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/lib/Cargo.toml', 'crate/lib/src/lib.rs', 'evidence.md', 'target_specs.json', 'verify.py', 'verify_result.json'])
        manifest_lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(manifest_lines), 8)
        listed = set()
        for line in manifest_lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("verify.py", "verify_result.json", "bodies.bin", "target_specs.json", "evidence.md", "crate/Cargo.toml", "crate/Cargo.lock"):
            self.assertIn(req, listed)

        for rs in (PACKET_DIR / "crate").rglob("*.rs"):
            txt = rs.read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", txt, f"Missing forbid(unsafe_code) in {rs}")

        raw_json = RESULT_PATH.read_text(encoding="utf-8")
        for forbidden in ("/home/", "/srv/", "/tmp/", "python3", "hostname", "bo" + "at_", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
            self.assertNotIn(forbidden, raw_json, f"Unexpected leak {forbidden!r} in verify_result.json")

    def test_records_schema_zero_peeking_and_bodies(self) -> None:
        r = self.result
        self.assertEqual(r["packet_id"], "RE-001-i3906-foundation-l1map-drops-wave3")
        self.assertEqual(r["component"], "foundation")
        self.assertEqual(r["target_sha256"], TARGET_SHA256)
        self.assertEqual(r["zero_peeking"]["target_text_reads_during_prediction"], 0)

        s = r["summary"]
        self.assertEqual(s["window_count"], 87)
        self.assertEqual(s["total_bytes"], 23768)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["placed_reloc_count"], 295)
        self.assertEqual(s["reloc_count"], 607)
        self.assertEqual(s["raw_equal_bytes"], 22784)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), s["bodies_sha256"])

        witness_vas = {int(v, 16) for v in r["witness_vas"]}
        self.assertEqual(witness_vas, {0x18943D0})

        recs = r["records"]
        self.assertEqual(len(recs), 87)
        seen_starts = set()
        for rec in recs:
            start = int(rec["target_start"], 16)
            end = int(rec["target_end"], 16)
            length = rec["length"]
            self.assertEqual(end - start, length)
            self.assertNotIn(start, seen_starts)
            self.assertNotIn(start, witness_vas)
            seen_starts.add(start)
            self.assertEqual(rec["component"], "foundation")
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)

            off = rec["source_offset"]
            slice_bytes = self.bodies[off : off + length]
            self.assertEqual(len(slice_bytes), length)
            self.assertEqual(hashlib.sha256(slice_bytes).hexdigest(), rec["source_body_sha256"])

            for rel in rec["relocations"]:
                self.assertIn(rel["kind"], ALLOWED_RELOC_KINDS)
                self.assertEqual(rel["width"], 4)
                self.assertIsInstance(rel["kind"], int)

        nc = r["negative_controls"]
        for k in (
            "corrupted_non_reloc_byte",
            "corrupted_placed_got_reloc",
            "corrupted_placed_plt_reloc",
            "cross_stride_template_mismatch",
        ):
            self.assertEqual(nc[k]["status"], "detected")

    def test_post_promotion_safe_registry_disjointness_and_staging(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        existing_spans = []
        exact_set = set()
        for w in reg.get("windows", []):
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            existing_spans.append((s, e))
            exact_set.add((s, e))

        pkt_rel = "research/work-items/RE-001-i3906-foundation-l1map-drops-wave3/verify_result.json"
        bodies_rel = "research/work-items/RE-001-i3906-foundation-l1map-drops-wave3/bodies.bin"
        staged_windows = []

        for idx, rec in enumerate(self.result["records"]):
            s = int(rec["target_start"], 16)
            e = int(rec["target_end"], 16)
            if (s, e) not in exact_set:
                for es, ee in existing_spans:
                    if s < ee and es < e:
                        self.fail(f"Partial overlap with registry window [0x{es:x}, 0x{ee:x}) for [0x{s:x}, 0x{e:x})")
            entry = {
                "id": rec["id"],
                "label": f"L1Map drop_in_place ({rec['target_start']}, {rec['length']} B)",
                "component": "foundation",
                "target": "node115",
                "start": s,
                "end": e,
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bodies_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 base/src/l1_map drop_in_place rebuild",
                "evidence": pkt_rel,
            }
            if rec["relocations"]:
                entry["relocations"] = {
                    "path": pkt_rel,
                    "pointer": ["records", idx, "relocations"],
                }
            staged_windows.append(entry)

        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        comps = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        staged = {
            "schema_version": reg.get("schema_version", 1),
            "targets": reg["targets"],
            "windows": staged_windows,
            "evidence_sha256": {
                pkt_rel: sha256_file(RESULT_PATH),
                bodies_rel: sha256_file(BODIES_PATH),
            },
        }
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_l1map_drops_w2_") as td:
            staged_path = Path(td) / "byte-windows-staged.json"
            staged_path.write_text(json.dumps(staged), encoding="utf-8")
            repo_bin = ROOT / "artifacts" / "node" / "115" / "hl-node"
            if repo_bin.is_file() and repo_bin.stat().st_size > 1_000_000:
                cov = byte_progress.load_coverage(ROOT, staged_path, comps)
                f_entry = cov["components"]["foundation"]
                self.assertEqual(f_entry["windows"], 87)
                self.assertEqual(f_entry["bytes"], 23768)
                self.assertEqual(f_entry["raw_equal_bytes"], 22784)
            else:
                loaded = byte_progress.load_registry(ROOT, staged_path)
                self.assertEqual(len(loaded["windows"]), 87)

    def test_live_rebuild_against_target_binary_if_present(self) -> None:
        cands = [
            os.environ.get("HL_NODE_115_BIN", ""),
            str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
            str(ROOT / "artifacts" / "hl-node-115"),
            str(ROOT / "work" / "hl-node-115"),
            "/srv/lfs-cache/hl-node-115",
        ]
        bin_path = next((Path(c) for c in cands if c and Path(c).is_file() and Path(c).stat().st_size > 1_000_000), None)
        if bin_path is None:
            self.skipTest("hl-node-115 binary not present locally")
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(VERIFY_PY), "--binary", str(bin_path), "--rust-tests"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"verify.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-001-i3906-foundation-l1map-drops-wave3: 87 FDEs / 23,768 B", res.stdout)


if __name__ == "__main__":
    unittest.main()
