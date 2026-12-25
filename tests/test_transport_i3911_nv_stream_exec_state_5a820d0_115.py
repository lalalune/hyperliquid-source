#!/usr/bin/env python3
"""Tests for RE-012-i3911-nv-stream-exec-state-5a820d0 (hl-node #115, 0x5a820d0, Refs #3911)."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-012-i3911-nv-stream-exec-state-5a820d0"


def _load_verify():
    spec = importlib.util.spec_from_file_location("nv_stream_5a820d0_verify", PACKET / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTransportNvStreamExecState5a820d0(unittest.TestCase):
    def test_manifest_and_hygiene(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 17)
        for line in lines:
            expected, rel = line.split(None, 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing manifest file {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA-256 mismatch for {rel}")
            if not rel.endswith(".bin"):
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("/home/", txt, f"/home/ path leaked in {rel}")
                self.assertNotIn("/srv/", txt, f"/srv/ path leaked in {rel}")
        rs_roots = [
            PACKET / "harness/src/main.rs",
            PACKET / "harness/base/src/lib.rs",
            PACKET / "harness/net/src/lib.rs",
            PACKET / "harness/messages/src/lib.rs",
            PACKET / "harness/state_crate/src/lib.rs",
        ]
        for rs in rs_roots:
            head = rs.read_text(encoding="utf-8").splitlines()[:5]
            self.assertIn("#![forbid(unsafe_code)]", head, f"missing forbid(unsafe_code) in {rs}")

    def test_committed_bytes_controls_and_overlaps(self) -> None:
        mod = _load_verify()
        doc = mod.check_committed()
        self.assertEqual(doc["target_sha256"], mod.TARGET_SHA256)
        self.assertEqual(doc["component"], "transport")
        self.assertEqual(len(doc["records"]), 1)
        rec = doc["records"][0]
        self.assertEqual(rec["id"], "node115-fp-transport-nv-stream-exec-state-5a820d0")
        self.assertEqual(rec["start"], 0x5A820D0)
        self.assertEqual(rec["end"], 0x5A82666)
        self.assertEqual(rec["size"], 1430)
        self.assertTrue(rec["relocation_qualified"])
        self.assertEqual(rec["non_relocation_difference_count"], 0)
        self.assertIn(rec["unwind_verdict"], ("equal", "padding"))
        self.assertEqual(rec["lsda_call_sites"], 22)
        self.assertTrue(doc["source_controls"]["ctl_question_mark_recv"]["rejected"])
        self.assertTrue(doc["source_controls"]["ctl_cmov_max"]["rejected"])
        for r in rec["relocations"]:
            self.assertIsInstance(r["kind"], int)
            self.assertEqual(r["width"], 4)

    def test_verify_cli_check(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", "-O", str(PACKET / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: node115-fp-transport-nv-stream-exec-state-5a820d0 0x5a820d0..0x5a82666", r.stdout)
        self.assertIn("0 non-reloc diffs", r.stdout)


if __name__ == "__main__":
    unittest.main()
