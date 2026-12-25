#!/usr/bin/env python3
"""Regression & post-promotion-safe verification for RE-010-i3912-action-wire-relocations-wave1 (#3912)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-010-i3912-action-wire-relocations-wave1"
COMP_PATH = PACKET_DIR / "comparison.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
REBUILD_PY = PACKET_DIR / "rebuild.py"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_rebuild():
    spec = importlib.util.spec_from_file_location("rebuild_action_wire", REBUILD_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestActionWireI3912RelocationsWave1(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.placed = PLACED_PATH.read_bytes()

    def test_manifest_and_hygiene(self) -> None:
        lines = [l.strip() for l in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)
        listed = set()
        for line in lines:
            digest, rel = line.split("  ", 1)
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing file in manifest: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        for req in ("README.md", "comparison.json", "placed.bin", "rebuild.py", "specs.json"):
            self.assertIn(req, listed)

        raw = COMP_PATH.read_text(encoding="utf-8")
        for tok in ("/home/", "/srv/", "/tmp/", "bo" + "at_", "gh" + "p_", "github" + "_pat_", "PRIVATE " + "KEY-----"):
            self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in comparison.json")

    def test_schema_zero_peeking_and_negative_controls(self) -> None:
        c = self.comp
        self.assertEqual(c["packet_id"], "RE-010-i3912-action-wire-relocations-wave1")
        self.assertEqual(c["component"], "action-wire")
        self.assertEqual(c["issue"], 3912)
        self.assertEqual(c["target_sha256"], TARGET_SHA256)
        self.assertEqual(c["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(c["zero_peeking"]["witness_target_overlap"], 0)

        s = c["summary"]
        self.assertEqual(s["window_count"], 568)
        self.assertEqual(s["placed_reloc_count"], 5778)
        self.assertEqual(s["raw_equal_gain_bytes"], 22470)
        self.assertEqual(s["newly_raw_equal_windows"], 32)
        self.assertEqual(s["non_reloc_diff_bytes"], 0)
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), s["placed_bin_sha256"])

        witness_vas = {int(v, 16) for v in c["witness_vas"]}
        recs = c["records"]
        self.assertEqual(len(recs), 568)
        seen = set()
        for rec in recs:
            start = rec["start"]
            end = rec["end"]
            length = rec["length"]
            self.assertEqual(end - start, length)
            self.assertNotIn(start, seen)
            self.assertNotIn(start, witness_vas)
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

        nc = c["negative_controls"]
        self.assertEqual(nc["truncation"]["status"], "detected")
        self.assertEqual(nc["va_plus_1_shift"]["detected"], nc["va_plus_1_shift"]["tested"])
        self.assertEqual(nc["tva_plus_4_perturb"]["detected"], nc["tva_plus_4_perturb"]["tested"])
        self.assertEqual(nc["non_reloc_bitflip"]["detected"], nc["non_reloc_bitflip"]["tested"])
        self.assertEqual(nc["reversibility"]["verified"], 568)

    def test_post_promotion_safe_staged_byte_progress_coverage(self) -> None:
        mod = load_rebuild()
        cov = mod.stage_check(self.comp, COMP_PATH.read_bytes(), self.placed)
        ce = cov["components"]["action-wire"]
        s = self.comp["summary"]
        self.assertEqual(ce["windows"], s["window_count"])
        self.assertEqual(ce["bytes"], s["total_bytes"])
        self.assertEqual(ce["raw_equal_bytes"], s["raw_equal_bytes"])
        self.assertEqual(ce["raw_equal_windows"], s["newly_raw_equal_windows"])

    def test_live_replay_rejects_withdrawn_placed_source(self) -> None:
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
            [sys.executable, "-O", "-B", str(REBUILD_PY), "--binary", str(bin_path), "--double-build"],
            capture_output=True,
            text=True,
        )
        # Rule (g) withdrawal: the historical placement generator must no longer
        # consume the active registry as though these were compiled ELF bodies.
        # The other tests continue to authenticate and replay the frozen archive.
        self.assertNotEqual(res.returncode, 0)
        # The independently compiled Agent is back. Even with Wave 1's
        # field cleared, its input had twelve earlier predictions in it.
        self.assertIn('Masked source SHA-256 mismatch for 0x14cef90 '
                      '(node115-fp-action-wire-entry-14cef90)', res.stderr)


if __name__ == "__main__":
    unittest.main()
