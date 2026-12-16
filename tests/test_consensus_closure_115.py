#!/usr/bin/env python3
"""Targeted tests for RE-008-node115-consensus-closure."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PKT = REPO / "research" / "work-items" / "RE-008-node115-consensus-closure"


class TestConsensusClosure115(unittest.TestCase):
    def test_manifest_and_inventory_counts(self) -> None:
        manifest = PKT / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3)
        for ln in lines:
            expected_sha, rel = ln.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"manifest mismatch for {rel}")

        rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        sm = rec["summary"]
        self.assertEqual(sm["source_file_count"], 17)
        self.assertEqual(sm["total_locations"], 115)
        self.assertEqual(sm["location_fde_count"], 54)
        self.assertEqual(sm["location_fde_bytes"], 213310)
        self.assertEqual(sm["business_fde_count"], 27)
        self.assertEqual(rec["compiled_byte_identity_honest_summary"]["matched_fde_windows"], 59)
        self.assertEqual(rec["compiled_byte_identity_honest_summary"]["matched_bytes"], 9159)
        self.assertFalse(rec["compiled_byte_identity_honest_summary"]["identity_gate_satisfied"])

    def test_verifier_self_test(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("17/17 node/src/consensus files", proc.stdout)
        self.assertIn("115/115 Locations", proc.stdout)
        self.assertIn("54 Location FDEs (213310 B)", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)



class ConsensusClosure115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-008-node115-consensus-closure', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.slice_va(_B(b'abcd'), _L([0, 0, 4]), True, 2)
        self.assertEqual(tool.slice_va(b'abcd', (0, 0, 4), 0, 2), b'ab')



if __name__ == "__main__":
    unittest.main()
