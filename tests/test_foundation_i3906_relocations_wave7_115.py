#!/usr/bin/env python3
"""Regression tests for RE-001-i3906-foundation-relocations-wave7 (#3906)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research" / "work-items" / "RE-001-i3906-foundation-relocations-wave7"
SPECS_PATH = PKT / "specs.json"
COMP_PATH = PKT / "comparison.json"
PLACED_PATH = PKT / "placed.bin"
MANIFEST_PATH = PKT / "MANIFEST.sha256"
REBUILD_PY = PKT / "rebuild.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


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


class TestFoundationI3906RelocationsWave7(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.comp = json.loads(COMP_PATH.read_text(encoding="utf-8"))
        cls.specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    def test_manifest_and_hygiene(self) -> None:
        entries = verify_packets.parse_manifest(MANIFEST_PATH)
        self.assertEqual(len(entries), 5)
        listed = set()
        for digest, rel in entries:
            fp = PKT / rel
            self.assertTrue(fp.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(sha256_file(fp), digest, f"Digest mismatch for {rel}")
            listed.add(rel)
        self.assertEqual(listed, {"README.md", "comparison.json", "placed.bin", "rebuild.py", "specs.json"})

        for name in ("README.md", "specs.json"):
            raw = (PKT / name).read_text(encoding="utf-8")
            for tok in ("/home/", "/srv/", "/tmp/", "gh" + "p_", "PRIVATE " + "KEY-----"):
                self.assertNotIn(tok, raw, f"Unexpected leak {tok!r} in {name}")

    def test_zero_peeking_and_schema_invariants(self) -> None:
        c = self.comp
        self.assertEqual(c["packet_id"], "RE-001-i3906-foundation-relocations-wave7")
        self.assertEqual(c["issue"], "#3906")
        self.assertEqual(c["component"], "foundation")
        self.assertEqual(c["target_sha256"], TARGET_SHA256)

        zp = c["zero_peeking"]
        self.assertEqual(zp["target_text_reads_during_prediction"], 0)
        self.assertTrue(zp["witness_target_disjoint"])
        self.assertGreater(zp["witness_window_count"], 1000)

        wvas = {int(s) for s, _ in self.specs["witness_spans"]}
        tvas = {int(t["start"]) for t in self.specs["target_spans"]}
        self.assertTrue(wvas.isdisjoint(tvas))

        s = c["summary"]
        self.assertEqual(s["mismatches"], 0)
        self.assertGreater(s["window_count"], 4000)
        self.assertGreater(s["raw_equal_gain_bytes"], 20000)
        self.assertEqual(sha256_file(PLACED_PATH), s["placed_bin_sha256"])

        recs = c["records"]
        self.assertEqual(len(recs), s["window_count"])
        for rec in recs[:50] + recs[-50:]:
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertIsInstance(rec["source_offset"], int)
            self.assertEqual(rec["length"], rec["end"] - rec["start"])
            self.assertGreater(rec["raw_equal_gain"], 0)
            self.assertEqual(len(rec["source_body_sha256"]), 64)
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["offset"], int)
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["width"], int)
                self.assertEqual(rel["width"], 4)

    def test_live_rebuild_double_build_and_controls(self) -> None:
        target = find_target_binary()
        if target is None:
            self.skipTest("hl-node-115 binary not present locally")
        res = subprocess.run(
            [
                sys.executable, "-O", "-B", str(REBUILD_PY),
                "--binary", target, "--check", "--double-build", "--controls",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=f"rebuild.py failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("PASS RE-001-i3906-foundation-relocations-wave7:", res.stdout)

    def test_post_promotion_self_evidence_skip_guard_present(self) -> None:
        src = REBUILD_PY.read_text(encoding="utf-8")
        self.assertIn("SELF_EVIDENCE", src)
        self.assertIn('if cand.get("evidence") == SELF_EVIDENCE:', src)


if __name__ == "__main__":
    unittest.main()
