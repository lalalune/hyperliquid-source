#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-multisig-rmp-serializers (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-multisig-rmp-serializers"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912MultisigRmpSerializers115(unittest.TestCase):
    def test_manifest_and_clean_source(self) -> None:
        self.assertFalse((PACKET / "__pycache__").exists())
        driver = (PACKET / "driver.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", driver)
        self.assertNotIn("unsafe {", driver)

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

    def test_verify_self_test_and_records(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 5/5 FDEs relocation-qualified (1973 B total", proc.stdout)
        self.assertIn("58 +8B relocation shifts", proc.stdout)
        self.assertIn("5 extent truncations", proc.stdout)
        self.assertIn("16 rodata literal mutations", proc.stdout)

        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        sm = doc["summary"]
        self.assertEqual(sm["fdes"], 5)
        self.assertEqual(sm["total_bytes"], 1973)
        self.assertEqual(sm["relocation_qualified_fdes"], 5)
        self.assertEqual(sm["total_relocations"], 58)
        self.assertEqual(sm["non_relocation_bytes"], sm["equal_non_relocation_bytes"])

        # Cross-check against research/byte-windows.json once synced on main
        bw = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        by_id = {w["id"]: w for w in bw["windows"]}
        present = [r for r in doc["records"] if r["id"] in by_id]
        if present:
            self.assertEqual(len(present), 5)
            rec_rel = str((PACKET / "records.json").relative_to(ROOT))
            bin_rel = str((PACKET / "rebuilt.bin").relative_to(ROOT))
            self.assertEqual(
                bw["evidence_sha256"][rec_rel],
                hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest(),
            )
            self.assertEqual(
                bw["evidence_sha256"][bin_rel],
                hashlib.sha256((PACKET / "rebuilt.bin").read_bytes()).hexdigest(),
            )
            for r in doc["records"]:
                w = by_id[r["id"]]
                self.assertEqual(w["component"], "action-wire")
                self.assertNotIn("dependency", w)
                self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
                self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])



class ActionWireI3912MultisigRmpSerializers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-005-i3912-multisig-rmp-serializers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.sha256_bytes(_B(b'x'))
        with self.assertRaises(ValueError):
            tool.parse_obj_funcs(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.self_test(_S('/nonexistent'))
        self.assertEqual(len(tool.sha256_bytes(b'x')), 64)



if __name__ == "__main__":
    unittest.main()
