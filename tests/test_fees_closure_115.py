"""Tests for RE-004-node115-fees-closure full-scope node #115 fees closure."""

from __future__ import annotations

import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-004-node115-fees-closure"


class FeesClosure115Test(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("4/4 files", proc.stdout)
        self.assertIn("4/4 Locations", proc.stdout)
        self.assertIn("17/17 Location FDEs", proc.stdout)
        self.assertIn("15/15 FeeTracker business FDEs", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_records_summary_and_manifest(self) -> None:
        records = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(
            records["observed_source_files"],
            [
                "l1/src/fees/compute.rs",
                "l1/src/fees/fees.rs",
                "l1/src/raw_vlm.rs",
                "l1/src/scaled_vlm.rs",
            ],
        )
        self.assertEqual(records["summary"]["combined_unique_fdes"], 32)
        self.assertEqual(records["summary"]["combined_unique_fde_bytes"], 57013)
        proc = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)



class FeesClosure115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-004-node115-fees-closure', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.scan_fees_locations(_B(b'\x00' * 64), _D({}))
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), {})



if __name__ == "__main__":
    unittest.main()
