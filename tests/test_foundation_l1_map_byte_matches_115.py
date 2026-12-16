"""Regression tests for node #115 foundation base/src/l1_map/entry.rs byte matches."""

import hashlib
import json
from pathlib import Path
import subprocess
import os
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-l1-map-byte-matches"
sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402


class TestFoundationL1MapByteMatches115(unittest.TestCase):
    def test_manifest_integrity(self):
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual(len(entries), 4)
        for expected_sha, rel in entries:
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"digest mismatch for {rel}")

    def test_live_compile_and_negative_controls(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["component"], "foundation")
        self.assertEqual(records["summary"]["window_count"], 79)
        self.assertEqual(records["summary"]["total_bytes"], 19901)
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("79/79 relocation-qualified", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)



class FoundationL1MapByteMatches115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-001-node115-foundation-l1-map-byte-matches', 'verify.py'))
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
            tool.check_no_internal_overlaps(_L([(0, 1), (2, 3)]))
        with self.assertRaises(ValueError):
            tool.method_name(_S('x_get'))
        with self.assertRaises(ValueError):
            tool.verify(self_test=1)
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), {})
        self.assertIsNone(tool.check_no_internal_overlaps([(0, 1), (2, 3)]))
        self.assertEqual(tool.method_name('x_get'), 'get')



if __name__ == "__main__":
    unittest.main()
