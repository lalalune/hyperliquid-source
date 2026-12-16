"""Tests for RE-010-node115-action-dispatch-logic-byte-matches."""

from __future__ import annotations

import hashlib
import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO
    / "research"
    / "work-items"
    / "RE-010-node115-action-dispatch-logic-byte-matches"
)

sys.path.insert(0, str(REPO / "tools"))
import verify_packets as vp  # noqa: E402


class TestActionDispatchLogicByteMatches115(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("19/19 relocation-qualified, 20712 B", proc.stdout)
        self.assertIn("action-dispatch 19w/20712B", proc.stdout)
        self.assertIn("5/5 negative controls rejected", proc.stdout)

    def test_records_attribution_and_licenses(self) -> None:
        records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        sm = records["summary"]
        self.assertEqual(sm["windows"], 19)
        self.assertEqual(sm["total_bytes"], 20712)
        self.assertEqual(sm["relocation_qualified_windows"], 19)
        self.assertGreaterEqual(sm["raw_equal_bytes"], 19700)
        self.assertEqual(sm["by_component"]["action-dispatch"]["windows"], 19)
        self.assertEqual(sm["by_component"]["action-dispatch"]["bytes"], 20712)
        self.assertEqual(sm["by_family"]["e2b_1087"]["windows"], 10)
        self.assertEqual(sm["by_family"]["e2b_1061"]["windows"], 6)
        self.assertEqual(sm["by_family"]["e2b_1217"]["windows"], 2)
        self.assertEqual(sm["by_family"]["e2b_1042"]["windows"], 1)

        for w in records["windows"]:
            self.assertNotIn("dependency", w)
            self.assertEqual(w["component"], "action-dispatch")
            sym = w["compiled_section"]
            for bad in ("drop_in_place", "core::", "alloc::", "std::", "hashbrown", "indexmap"):
                self.assertNotIn(bad, sym)
            for rel in w["relocations"]:
                self.assertEqual(rel["width"], 4)
                self.assertIn(rel["kind"], (2, 4, 9))
                self.assertNotIn("relaxation", rel)

        rs_files = sorted((PACKET_DIR / "harness").rglob("*.rs"))
        self.assertEqual(len(rs_files), 5)
        for rs in rs_files:
            txt = rs.read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", txt)

        licenses = json.loads((PACKET_DIR / "licenses.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(licenses), 5)
        for pkg, spdx in licenses.items():
            self.assertNotEqual(spdx, "UNKNOWN", msg=f"unknown license for {pkg}")
            self.assertTrue(
                any(tok in spdx for tok in ("MIT", "Apache-2.0", "Unlicense", "BSD")),
                msg=f"non-permissive license for {pkg}: {spdx}",
            )

    def test_manifest_and_packet_hygiene(self) -> None:
        proc = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        entries = vp.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual(len(entries), 15)
        for digest, rel in entries:
            target = vp.resolved(REPO, PACKET_DIR, rel)
            self.assertTrue(target.is_file(), msg=f"missing manifest file {rel}")
            self.assertEqual(
                hashlib.sha256(target.read_bytes()).hexdigest(),
                digest,
                msg=f"digest mismatch {rel}",
            )
        self.assertFalse(list(PACKET_DIR.rglob("__pycache__")))
        self.assertFalse(list(PACKET_DIR.rglob("*.pyc")))



class ActionDispatchLogicByteMatches115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-action-dispatch-logic-byte-matches', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.is_forbidden_symbol(_S('x'))
        with self.assertRaises(ValueError):
            tool.collect_rel32_branch_targets(_B(b'\xe8\x00\x00\x00\x00\x90'), True)
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), [])
        self.assertEqual(tool.collect_rel32_branch_targets(b'\xe8\x00\x00\x00\x00\x90', 0x1000), {0x1005})



if __name__ == "__main__":
    unittest.main()
