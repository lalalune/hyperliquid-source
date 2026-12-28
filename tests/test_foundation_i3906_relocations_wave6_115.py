#!/usr/bin/env python3
"""Regression & post-promotion-safe verification for RE-001-i3906-foundation-relocations-wave6 (#3906)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-relocations-wave6"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
REBUILD_PY = PACKET_DIR / "rebuild.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PLACED_SHA256 = "8d81b89605801c228e5dc8acb46834aa0ed3ecd395ef9d5a9b1e776b098e2a7d"
EXCLUDED_VAS = {
    0x46AA760, 0x1568DE0, 0x1547530,
    0x4FBC3C0, 0x4FBC5A0, 0x2A35190,
    0x15AE430, 0x158C120, 0x1589FF0, 0x1589E80,
    0x15AACA0, 0x15AAF10, 0x15AD750, 0x15DA930,
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_target_binary() -> str | None:
    for c in (
        os.environ.get("HL_NODE_115_BIN", ""),
        str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
        str(ROOT / "artifacts" / "hl-node-115"),
        str(ROOT / "work" / "hl-node-115"),
    ):
        if c and Path(c).is_file() and Path(c).stat().st_size > 1_000_000:
            return c
    return None


class TestFoundationI3906RelocationsWave6(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.placed = PLACED_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-relocations-wave6/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['comparison.json', 'evidence.md', 'placed.bin', 'rebuild.py', 'specs.json'])
        entries = verify_packets.parse_manifest(MANIFEST_PATH)
        self.assertGreaterEqual(len(entries), 5)
        listed = set()
        for digest, rel in entries:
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
        self.assertEqual(c["packet_id"], "RE-001-i3906-foundation-relocations-wave6")
        self.assertEqual(c["issue"], "#3906")
        self.assertEqual(c["component"], "foundation")
        self.assertEqual(c["target_sha256"], TARGET_SHA256)
        self.assertEqual(c["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(c["zero_peeking"]["witness_target_overlap"], 0)
        self.assertEqual(
            c["zero_peeking"]["placed_by_rule"],
            {"got_glob_dat": 2681, "plt": 4547, "universal_witness_sym_ge50": 9075},
        )

        s = c["summary"]
        self.assertEqual(s["family_count"], 3978)
        self.assertEqual(s["window_count"], 5034)
        self.assertEqual(s["total_bytes"], 5708968)
        self.assertEqual(s["placed_reloc_count"], 16303)
        self.assertEqual(s["raw_equal_gain_bytes"], 63038)
        self.assertEqual(s["newly_raw_equal_windows"], 18)
        self.assertEqual(s["newly_raw_equal_bytes"], 4306)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(s["placed_bin_sha256"], PLACED_SHA256)
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), PLACED_SHA256)

        witness_vas = {int(v, 16) for v in c["witness_vas"]}
        self.assertEqual(len(witness_vas), 4887)

        recs = c["records"]
        self.assertEqual(len(recs), 5034)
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
        self.assertEqual(nc["reversibility"]["verified"], 5034)

    def test_post_promotion_safe_staged_byte_progress_coverage(self) -> None:
        reg = byte_progress.load_registry(ROOT)
        existing_spans = {
            (
                int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
                int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
            )
            for w in reg.get("windows", [])
        }
        pkt_rel = "research/work-items/RE-001-i3906-foundation-relocations-wave6/comparison.json"
        bin_rel = "research/work-items/RE-001-i3906-foundation-relocations-wave6/placed.bin"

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

        target_bin = find_target_binary()
        if target_bin is None:
            return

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
        with tempfile.TemporaryDirectory(dir=work_dir, prefix="stage_fnd_reloc_w6_") as td:
            td_path = Path(td)
            (td_path / "provenance").mkdir(parents=True)
            shutil.copy2(ROOT / "provenance" / "artifacts.json", td_path / "provenance" / "artifacts.json")
            target_rel = reg["targets"]["node115"]["path"]
            dst_bin = td_path / target_rel
            dst_bin.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(Path(target_bin), dst_bin)
            except OSError:
                shutil.copy2(Path(target_bin), dst_bin)
            dst_pkt = td_path / "research" / "work-items" / "RE-001-i3906-foundation-relocations-wave6"
            dst_pkt.mkdir(parents=True, exist_ok=True)
            try:
                os.link(COMP_PATH, dst_pkt / "comparison.json")
                os.link(PLACED_PATH, dst_pkt / "placed.bin")
            except OSError:
                shutil.copy2(COMP_PATH, dst_pkt / "comparison.json")
                shutil.copy2(PLACED_PATH, dst_pkt / "placed.bin")
            staged_path = td_path / "staged.json"
            staged_path.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(td_path, "staged.json", comps)
            f_entry = cov["components"]["foundation"]
            self.assertEqual(f_entry["windows"], 5034)
            self.assertEqual(f_entry["bytes"], self.comp["summary"]["total_bytes"])
            self.assertEqual(f_entry["raw_equal_bytes"], self.comp["summary"]["raw_equal_bytes"])
            self.assertEqual(f_entry["raw_equal_windows"], 18)

    def test_live_double_build_against_target_binary_if_present(self) -> None:
        target = find_target_binary()
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        res = subprocess.run(
            [sys.executable, "-O", "-B", str(REBUILD_PY), "--binary", target, "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"rebuild.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-001-i3906-foundation-relocations-wave6", res.stdout)


if __name__ == "__main__":
    unittest.main()
