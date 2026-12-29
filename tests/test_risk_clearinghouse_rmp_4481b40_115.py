#!/usr/bin/env python3
"""Unit tests for RE-007-i3916-risk-clearinghouse-rmp-4481b40 (node #115, Part of #3916)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40"
PKT = ROOT / REL
SHARD = ROOT / "research/byte-windows/risk-clearinghouse-rmp-4481b40-115.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as tcet  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


class RiskClearinghouseRmp115Test(unittest.TestCase):
    def test_manifest_complete_and_valid(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        listed = {}
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            digest, relpath = line.split("  ", 1)
            p = PKT / relpath
            self.assertTrue(p.is_file(), f"missing manifest file {relpath}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, relpath)
            listed[relpath] = digest
        actual = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256"
        }
        self.assertEqual(set(listed), actual)

    def test_verify_check_and_self_test(self):
        r = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--check", "--self-test"],
            cwd=str(ROOT),
            text=True,
            capture_output=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK PASS:", r.stdout)
        self.assertIn("SELF-TEST PASS:", r.stdout)

    def test_register_check_and_unwind(self):
        r = subprocess.run(
            [sys.executable, str(PKT / "register.py"), "--check"],
            cwd=str(ROOT),
            text=True,
            capture_output=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("REGISTER CHECK PASS:", r.stdout)

        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard["windows"]), 2)
        target_uc = uc.load_target()
        for w in shard["windows"]:
            self.assertEqual(w["component"], "risk")
            self.assertEqual(w["source_kind"], "clean-room rebuild")
            self.assertEqual(w["unwind"]["result"], "equal")
            self.assertEqual(w["unwind"]["fde_bytes"], 76)
            self.assertEqual(w["unwind"]["lsda_bytes"], 0)
            self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target_uc))

    def test_committed_evidence_text_clean(self):
        targets = [SHARD] + sorted(
            p
            for p in PKT.rglob("*")
            if p.is_file() and p.suffix in {".json", ".md", ".log"}
        )
        for p in targets:
            _, fault = tcet.examine(p)
            self.assertIsNone(fault, f"{p}: {fault}")


if __name__ == "__main__":
    unittest.main()
