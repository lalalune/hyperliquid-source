#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-action-wire-peer-relocations (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import runpy
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-005-i3912-action-wire-peer-relocations"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912PeerRelocations115(unittest.TestCase):
    def test_prior_candidates_preserve_target_identity(self) -> None:
        rebuild = runpy.run_path(str(PACKET / "rebuild.py"))
        original = dict(target="node115", start=8, end=16, target_body_sha256="1" * 64,
                        evidence=min(rebuild["CENSUS_DIRS"]) + "/census.json")
        peer = dict(original, evidence="peer/comparison.json", prior_candidate=original)
        later = dict(peer, evidence="later/comparison.json", prior_candidate=peer)
        unwrap = rebuild["unwrap_original"]
        self.assertIs(unwrap(later), original)
        for field, value in (("start", 9), ("end", 17), ("target", "other"),
                             ("target_body_sha256", "0" * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "extent or hash"):
                unwrap(dict(later, prior_candidate=dict(peer, **{field: value})))

    def test_manifest_and_rebuild_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-action-wire-peer-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'registry-inputs.json', 'registry-replay.txt', 'rejected.bin'])
        self.assertFalse((PACKET / "__pycache__").exists())
        manifest_lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 6)
        for line in manifest_lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--self-test"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 193 action-wire windows upgraded", proc.stdout)
        self.assertIn("38 newly 100% raw-equal", proc.stdout)
        self.assertIn("648 relocations placed", proc.stdout)
        self.assertIn("648/648 +8B shifts rejected", proc.stdout)
        self.assertIn("193/193 1-bit flips & reversibility verified", proc.stdout)

    def test_independent_reversibility_controls_and_registry(self) -> None:
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(), TARGET_SHA256)
        sec = {s["name"]: s for s in sections(node)}
        tshift = sec[".text"]["offset"] - sec[".text"]["address"]

        comp = json.loads((PACKET / "comparison.json").read_bytes())
        placed = (PACKET / "placed.bin").read_bytes()
        rejected = (PACKET / "rejected.bin").read_bytes()
        self.assertEqual(hashlib.sha256(placed).hexdigest(), comp["placed_sha256"])
        self.assertEqual(hashlib.sha256(rejected).hexdigest(), comp["rejected_sha256"])
        self.assertEqual(len(comp["records"]), 193)

        bw = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in bw["windows"]}
        comp_rel = str((PACKET / "comparison.json").relative_to(ROOT))
        placed_rel = str((PACKET / "placed.bin").relative_to(ROOT))

        raw_eq = 0
        placed_count = 0
        synced_count = 0
        for rec in comp["records"]:
            start, end = rec["start"], rec["end"]
            off = rec["source_offset"]
            out = placed[off : off + (end - start)]
            target = node[start + tshift : end + tshift]
            self.assertEqual(hashlib.sha256(out).hexdigest(), rec["placed_sha256"])
            self.assertEqual(hashlib.sha256(target).hexdigest(), rec["target_body_sha256"])

            # Verify every placed relocation & +8 shift failure
            rev = bytearray(out)
            for pf in rec["placed_fields"]:
                pos = pf["offset"]
                want = struct.pack("<i", pf["destination"] + pf["addend"] - (start + pos))
                self.assertEqual(out[pos : pos + 4], want)
                self.assertEqual(target[pos : pos + 4], want)
                shifted = struct.pack("<i", pf["destination"] + 8 + pf["addend"] - (start + pos))
                self.assertNotEqual(target[pos : pos + 4], shifted)
                rev[pos : pos + 4] = bytes(4)
                placed_count += 1
            self.assertEqual(hashlib.sha256(rev).hexdigest(), rec["unlinked_sha256"])

            res = byte_progress.compare(out, target, rec["relocations"])
            self.assertTrue(res["relocation_qualified"])
            if rec["raw_equal"]:
                self.assertEqual(rec["relocations"], [])
                self.assertEqual(out, target)
                raw_eq += 1

            w, = before([by_id[rec["id"]]])
            if w["component"] != "action-wire":
                # Another packet equals every byte, names the owner and kept the action-wire row.
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                self.assertIsNone(w.get("relocations"))
                w = w["prior_candidate"]
            self.assertEqual((w["component"], w["start"], w["end"]), ("action-wire", start, end))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            if w["evidence"] == comp_rel:
                synced_count += 1
                self.assertEqual(w["component"], "action-wire")
                self.assertNotIn("dependency", w)
                self.assertEqual(w["source"]["path"], placed_rel)
                self.assertEqual(w["source"]["body_sha256"], rec["placed_sha256"])
                base_prior = w["prior_candidate"]
                while isinstance(base_prior.get("prior_candidate"), dict) and "source" in base_prior["prior_candidate"]:
                    base_prior = base_prior["prior_candidate"]
                self.assertEqual(base_prior["source"]["body_sha256"], rec["unlinked_sha256"])
                if rec["raw_equal"]:
                    self.assertIsNone(w.get("relocations"))

        self.assertEqual((raw_eq, placed_count), (38, 648))
        if synced_count:
            self.assertGreaterEqual(synced_count, 1)
            self.assertLessEqual(synced_count, 193)


if __name__ == "__main__":
    unittest.main()
