#!/usr/bin/env python3
"""Unit tests for RE-011-node115-bridge-closure (complete node #115 bridge closure)."""

from __future__ import annotations

import hashlib
import subprocess
import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-011-node115-bridge-closure"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import verify_packets  # noqa: E402


class TestBridgeClosure115(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
        self.assertIn("PASS: 2/2 bridge files, 7/7 Locations (0 unreferenced)", res.stdout)
        self.assertIn("6/6 Location FDEs (8366 B)", res.stdout)
        self.assertIn("25/25 business FDEs (29054 B)", res.stdout)
        self.assertIn("combined 31/31 unique FDEs (37420 B)", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_manifest_integrity(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(rows), 3)
        for want, rel in rows:
            target = verify_packets.resolved(REPO_ROOT, PACKET_DIR, rel)
            self.assertIsNotNone(target)
            assert target is not None
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"SHA-256 mismatch for {rel}")



class BridgeClosure115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-011-node115-bridge-closure', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.scan_bridge(_D({}))
        with self.assertRaises(ValueError):
            tool.run_negative_controls(_D({}))



if __name__ == "__main__":
    unittest.main()
