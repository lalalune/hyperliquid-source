"""Tests for RE-001 first-party workspace ThinLTO Wave-1 census (node #115)."""

from __future__ import annotations

import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
if (HERE.parents[1] / "RE-001-node115-first-party-ws-thinlto-wave1-census").is_dir():
    PACKET_DIR = HERE.parents[1] / "RE-001-node115-first-party-ws-thinlto-wave1-census"
    REPO_ROOT = HERE.parents[4]
else:
    REPO_ROOT = HERE.parents[1]
    PACKET_DIR = (
        REPO_ROOT
        / "research"
        / "work-items"
        / "RE-001-node115-first-party-ws-thinlto-wave1-census"
    )

VERIFY_SCRIPT = PACKET_DIR / "verify.py"
WINDOWS_PATH = PACKET_DIR / "windows.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
LIB_SRC = PACKET_DIR / "harness" / "lib_fp" / "src" / "lib.rs"
BIN_SRC = PACKET_DIR / "harness" / "bin_fp" / "src" / "main.rs"


class FirstPartyWsThinLtoWave1Census115Tests(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--self-test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("PASS: 53/53 relocation-qualified, 14907 B", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_windows_schema_and_pure_first_party_invariants(self) -> None:
        rec = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        sm = rec["summary"]
        self.assertEqual(sm["windows"], 53)
        self.assertEqual(sm["total_bytes"], 14907)
        valid_comps = {
            c["id"]
            for c in json.loads((REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        }
        for w in rec["windows"]:
            self.assertIn(w["component"], valid_comps)
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["id"].startswith("node115-fp-wst-w1-"))
            self.assertNotIn("dependency", w)

    def test_forbid_unsafe_code_on_sources(self) -> None:
        for p in (LIB_SRC, BIN_SRC):
            src = p.read_text(encoding="utf-8")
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



class FirstPartyWsThinltoWave1Census115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-001-node115-first-party-ws-thinlto-wave1-census', 'verify.py'))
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
            tool.is_pure_fp_impl(_S('.text.x'))
        with self.assertRaises(ValueError):
            list(tool.iter_ar_elfs(_S('/nonexistent')))
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), [])
        self.assertFalse(tool.is_pure_fp_impl('.text.x'))



if __name__ == "__main__":
    unittest.main()
