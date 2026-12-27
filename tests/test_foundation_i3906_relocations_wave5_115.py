#!/usr/bin/env python3
"""Regression & post-promotion-safe verification for RE-001-i3906-foundation-relocations-wave5 (#3906)."""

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
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-relocations-wave5"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
REBUILD_PY = PACKET_DIR / "rebuild.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PLACED_SHA256 = "c96a3a2353374c9065c20b511046d2c127ffc603a8d0d33f7d48ccb8ee66423f"
EXCLUDED_VAS = {0x46AA760, 0x1568DE0, 0x1547530}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestFoundationI3906RelocationsWave5(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.placed = PLACED_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-relocations-wave5/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['comparison.json', 'evidence.md', 'placed.bin', 'rebuild.py', 'specs.json'])
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        listed = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing file in manifest: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("rebuild.py", "specs.json", "comparison.json", "placed.bin", "evidence.md"):
            self.assertIn(req, listed)

        raw = COMP_PATH.read_text(encoding="utf-8")
        for tok in (
            "/home/",
            "/srv/",
            "/tmp/",
            "python3",
            "hostname",
            "bo" + "at_",
            "gh" + "p_",
            "github" + "_pat_",
            "PRIVATE " + "KEY-----",
        ):
            self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in comparison.json")

    def test_schema_zero_peeking_and_negative_controls(self) -> None:
        c = self.comp
        self.assertEqual(c["packet_id"], "RE-001-i3906-foundation-relocations-wave5")
        self.assertEqual(c["issue"], "#3906")
        self.assertEqual(c["component"], "foundation")
        self.assertEqual(c["target_sha256"], TARGET_SHA256)
        self.assertEqual(c["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(c["zero_peeking"]["witness_target_overlap"], 0)
        self.assertEqual(
            c["zero_peeking"]["placed_by_rule"],
            {"got_glob_dat": 1280, "plt": 5817, "universal_witness_sym_ge100": 23623},
        )

        s = c["summary"]
        self.assertEqual(s["family_count"], 1978)
        self.assertEqual(s["window_count"], 6474)
        self.assertEqual(s["total_bytes"], 2399973)
        self.assertEqual(s["placed_reloc_count"], 30720)
        self.assertEqual(s["raw_equal_gain_bytes"], 120565)
        self.assertEqual(s["newly_raw_equal_windows"], 12)
        self.assertEqual(s["newly_raw_equal_bytes"], 3167)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["placed_bin_sha256"], PLACED_SHA256)
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), PLACED_SHA256)

        witness_vas = {int(v, 16) for v in c["witness_vas"]}
        self.assertEqual(len(witness_vas), 3662)

        recs = c["records"]
        self.assertEqual(len(recs), 6474)
        seen: set[int] = set()
        for rec in recs:
            start = rec["start"]
            end = rec["end"]
            length = rec["length"]
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(end - start, length)
            self.assertNotIn(start, seen)
            self.assertNotIn(start, witness_vas)
            self.assertNotIn(start, EXCLUDED_VAS)
            seen.add(start)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertGreater(rec["raw_equal_gain_bytes"], 0)
            off = rec["source_offset"]
            sl = self.placed[off : off + length]
            self.assertEqual(len(sl), length)
            self.assertEqual(hashlib.sha256(sl).hexdigest(), rec["source_body_sha256"])
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["offset"], int)
                self.assertIsInstance(rel["width"], int)
                self.assertEqual(rel["width"], 4)

        nc = c["negative_controls"]
        self.assertEqual(nc["truncation"]["status"], "detected")
        self.assertEqual(nc["va_plus_1_shift"]["detected"], 50)
        self.assertEqual(nc["tva_plus_4_perturb"]["detected"], 50)
        self.assertEqual(nc["non_reloc_bitflip"]["detected"], 50)
        self.assertEqual(nc["reversibility"]["verified"], 6474)

    def test_post_promotion_safe_staged_byte_progress_coverage(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        existing_spans = {
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
            )
            for w in reg.get("windows", [])
        }
        pkt_rel = "research/work-items/RE-001-i3906-foundation-relocations-wave5/comparison.json"
        bin_rel = "research/work-items/RE-001-i3906-foundation-relocations-wave5/placed.bin"

        staged_windows = []
        for idx, rec in enumerate(self.comp["records"]):
            self.assertIn((rec["start"], rec["end"]), existing_spans)
            entry = {
                "id": rec["id"],
                "label": rec["label"],
                "component": "foundation",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bin_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "length": rec["length"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "foundation zero-peeking relocation placement",
                "boundary_basis": "Exact node #115 .text FDE upgraded via pure ELF + held-out disjoint witness resolution",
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
                pkt_rel: sha256_file(COMP_PATH),
                bin_rel: sha256_file(PLACED_PATH),
            },
        }
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_fnd_reloc_w5_") as td:
            staged_path = Path(td) / "byte-windows-staged.json"
            staged_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, staged_path, comps)
            f_entry = cov["components"]["foundation"]
            self.assertEqual(f_entry["windows"], 6474)
            self.assertEqual(f_entry["bytes"], self.comp["summary"]["total_bytes"])
            self.assertEqual(f_entry["raw_equal_bytes"], self.comp["summary"]["raw_equal_bytes"])
            self.assertEqual(f_entry["raw_equal_windows"], 12)

    def test_live_double_build_against_target_binary_if_present(self) -> None:
        cands = [
            os.environ.get("HL_NODE_115_BIN", ""),
            str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
            str(ROOT / "artifacts" / "hl-node-115"),
            str(ROOT / "work" / "hl-node-115"),
        ]
        target = next((p for p in cands if p and Path(p).is_file() and Path(p).stat().st_size > 1_000_000), None)
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(REBUILD_PY), "--binary", target, "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"rebuild.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-001-i3906-foundation-relocations-wave5", res.stdout)


if __name__ == "__main__":
    unittest.main()
