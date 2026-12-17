"""Tests for RE-012-node115-node-runtime-closure."""

from __future__ import annotations

import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / "research" / "work-items" / "RE-012-node115-node-runtime-closure"


class TestNodeRuntimeClosure115(unittest.TestCase):
    def test_verify_self_test(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("21/21 non-consensus node/src files", proc.stdout)
        self.assertIn("342/342 Locations", proc.stdout)
        self.assertIn("99/99 FDEs", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_manifest_integrity(self) -> None:
        from tools.verify_packets import parse_manifest

        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual(len(entries), 3)
        proc = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)



class NodeRuntimeClosure115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-012-node115-node-runtime-closure', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(bytes(64)))
        with self.assertRaises(ValueError):
            tool.verify_records(_D(), b'', {}, {}, [], [])
        self.assertEqual(tool.parse_elf_sections(bytes(64)), {})



if __name__ == "__main__":
    unittest.main()
