"""Tests for RE-001 first-party Debug::fmt + Visitor::expecting Wave-1 census (node #115)."""

from __future__ import annotations

import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
if (HERE.parents[1] / "RE-001-node115-first-party-debug-wave1-census").is_dir():
    PACKET_DIR = HERE.parents[1] / "RE-001-node115-first-party-debug-wave1-census"
    REPO_ROOT = HERE.parents[4]
else:
    REPO_ROOT = HERE.parents[1]
    PACKET_DIR = (
        REPO_ROOT
        / "research"
        / "work-items"
        / "RE-001-node115-first-party-debug-wave1-census"
    )

VERIFY_SCRIPT = PACKET_DIR / "verify.py"
WINDOWS_PATH = PACKET_DIR / "windows.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
SOURCE_PATH = PACKET_DIR / "main.rs"


class FirstPartyDebugWave1Census115Tests(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--self-test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("PASS: 812/812 relocation-qualified, 24816 B", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_windows_schema_and_pure_first_party_invariants(self) -> None:
        rec = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        sm = rec["summary"]
        self.assertEqual(sm["windows"], 812)
        self.assertEqual(sm["total_bytes"], 24816)
        self.assertEqual(sm["by_kind"]["debug_fmt"]["windows"], 16)
        self.assertEqual(sm["by_kind"]["debug_fmt"]["bytes"], 4916)
        self.assertEqual(sm["by_kind"]["visitor_expecting"]["windows"], 796)
        self.assertEqual(sm["by_kind"]["visitor_expecting"]["bytes"], 19900)
        valid_comps = {
            c["id"]
            for c in json.loads((REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        }
        for w in rec["windows"]:
            self.assertIn(w["component"], valid_comps)
            self.assertIn(w["kind"], ("debug_fmt", "visitor_expecting"))
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["id"].startswith("node115-fp-dbg-w1-"))
            self.assertNotIn("dependency", w)

    def test_forbid_unsafe_code_on_source(self) -> None:
        src = SOURCE_PATH.read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe {", src)

    def test_manifest_sha256_valid(self) -> None:
        proc = subprocess.run(
            ["sha256sum", "-c", str(MANIFEST_PATH)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)



class FirstPartyDebugWave1Census115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-001-node115-first-party-debug-wave1-census', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _L(list):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.verify_non_overlap(_L([]))
        with self.assertRaises(ValueError):
            tool._find_repo_root(_S('/nonexistent'))
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), [])



if __name__ == "__main__":
    unittest.main()
