#!/usr/bin/env python3
"""Tests for RE-012-i3927-node-runtime-relocations-wave4 (strictly zero-peeking node #115 relocation promotion)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-012-i3927-node-runtime-relocations-wave4"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _find_binary() -> Path | None:
    cands: list[Path] = []
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        if os.environ.get(var):
            cands.append(Path(os.environ[var]))
    cands.extend([
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    return None


class TestNodeRuntimeRelocationsWave4(unittest.TestCase):
    def test_manifest_and_hygiene(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-relocations-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py', 'specs.json'])
        mp = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(mp.is_file())
        entries = verify_packets.parse_manifest(mp)
        self.assertEqual(len(entries), 5)
        for expected, rel in entries:
            fp = PACKET_DIR / rel
            self.assertTrue(fp.is_file(), f"Missing {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA mismatch for {rel}")
        for name in ("README.md", "specs.json", "comparison.json", "rebuild.py"):
            txt = (PACKET_DIR / name).read_text(encoding="utf-8")
            for forbidden in ("/home/", "/srv/", "/tmp/"):
                self.assertNotIn(forbidden, txt, f"Path leak {forbidden} in {name}")

    def test_comparison_schema_and_zero_peeking_invariants(self) -> None:
        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed = (PACKET_DIR / "placed.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "node-runtime")
        self.assertEqual(doc["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(doc["zero_peeking"]["witness_target_overlap"], 0)
        s = doc["summary"]
        self.assertEqual(s["mismatches"], 0)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(s["placed_bin_sha256"], hashlib.sha256(placed).hexdigest())
        self.assertEqual(len(doc["negative_controls"]), 5)
        for r in doc["records"]:
            self.assertIsInstance(r["start"], int)
            self.assertIsInstance(r["end"], int)
            self.assertEqual(r["source_length"], r["end"] - r["start"])
            chunk = placed[r["source_offset"] : r["source_offset"] + r["source_length"]]
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), r["source_body_sha256"])
            for rel in r["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertEqual(rel["width"], 4)

    def test_masked_digest_alone_cannot_select_a_later_placement(self):
        from importlib.util import module_from_spec, spec_from_file_location
        from unittest.mock import patch

        binary = _find_binary()
        if binary is None:
            self.skipTest("hl-node-115 binary not present locally")
        spec = spec_from_file_location("runtime_wave4", PACKET_DIR / "rebuild.py")
        wave = module_from_spec(spec)
        spec.loader.exec_module(wave)
        elf = binary.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(), TARGET_SHA256)
        meta = wave.parse_elf_metadata(elf)
        inputs = json.loads((PACKET_DIR / "specs.json").read_bytes())
        target, = (t for t in inputs["targets"] if t["start"] == 0x421A740)
        # All six fields use the same ELF import, so this replay needs no witnesses.
        rule = "elf_got_dyn:memcmp"
        single = {"targets": [target], "rules": {rule: inputs["rules"][rule]}}
        registry = byte_progress.load_registry(REPO_ROOT)
        live, = (w for w in registry["windows"] if w["id"] == target["id"])
        chain = wave.ReplacedRows(REPO_ROOT, registry)
        original = chain.pinned(live, lambda w: w["source"]["body_sha256"] == target["masked_source_sha256"])
        fields = chain.record(original["relocations"])
        first = target["predictions"][0]["offset"]

        def replay(row):
            with patch.object(byte_progress, "load_registry", return_value={**registry, "windows": [row]}):
                return wave.run_once(elf, meta, single)

        doc, placed = replay(live)
        self.assertEqual(doc["summary"]["raw_equal_gain_bytes"], 24)
        self.assertEqual(doc["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertEqual(hashlib.sha256(placed).hexdigest(), live["target_body_sha256"])
        # Neither a missing field nor a partial field is a valid placement input.
        for width in (None, 2):
            changed = [dict(r, width=width) if r["offset"] == first else r
                       for r in fields if width is not None or r["offset"] != first]
            with self.subTest(width=width), self.assertRaisesRegex(RuntimeError, "Could not resolve base window"):
                replay(dict(live, prior_candidate=dict(original, relocations=changed)))

        # The skipped replacement must still be verified after prediction.
        with self.assertRaisesRegex(AssertionError, "another source body"):
            replay(dict(live, source=dict(live["source"], body_sha256="0" * 64)))

    def test_live_rebuild_double_build_and_negative_controls(self) -> None:
        bp = _find_binary()
        if bp is None:
            self.skipTest("hl-node-115 binary not present locally")
        r = subprocess.run(
            [sys.executable, str(PACKET_DIR / "rebuild.py"), "--check", "--double-build", "--binary", str(bp)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"rebuild.py failed:\n{r.stdout}\n{r.stderr}")

    def test_staged_byte_progress_coverage_compatible(self) -> None:
        bp = _find_binary()
        if bp is None:
            self.skipTest("hl-node-115 binary not present locally")
        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed = (PACKET_DIR / "placed.bin").read_bytes()
        elf = bp.read_bytes()
        e_shoff = int.from_bytes(elf[40:48], "little")
        e_shentsize = int.from_bytes(elf[58:60], "little")
        e_shnum = int.from_bytes(elf[60:62], "little")
        e_shstrndx = int.from_bytes(elf[62:64], "little")
        shstr_off = int.from_bytes(
            elf[e_shoff + e_shstrndx * e_shentsize + 24 : e_shoff + e_shstrndx * e_shentsize + 32],
            "little",
        )
        text_va = text_off = 0
        for i in range(e_shnum):
            sh = e_shoff + i * e_shentsize
            nm_off = int.from_bytes(elf[sh : sh + 4], "little")
            end = elf.index(b"\x00", shstr_off + nm_off)
            if elf[shstr_off + nm_off : end] == b".text":
                text_va = int.from_bytes(elf[sh + 16 : sh + 24], "little")
                text_off = int.from_bytes(elf[sh + 24 : sh + 32], "little")
                break
        for r in doc["records"]:
            s, e = r["start"], r["end"]
            pb = placed[r["source_offset"] : r["source_offset"] + r["source_length"]]
            tb = elf[text_off + (s - text_va) : text_off + (e - text_va)]
            res = byte_progress.compare(pb, tb, r["relocations"])
            self.assertEqual(len(res["non_relocation_difference_offsets"]), 0)
            self.assertTrue(res["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
