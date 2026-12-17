"""Regression checks for the node #115 notional large-sort evidence packet."""
import hashlib
import json
import subprocess
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-notional-large-sort"


class NotionalLargeSortPacketTests(unittest.TestCase):
    def test_manifest_covers_packet_files(self):
        rows = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            rows[name] = digest
        expected = {"README.md", "records.json", "verify.py"}
        self.assertEqual(set(rows), expected)
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)

    def test_static_verifier_authenticates_target_and_controls(self):
        result = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--target",
             str(ROOT / "artifacts/node/115/hl-node")],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report["task_id"], "RE-007-node115-notional-large-sort")
        self.assertEqual(report["authenticated_fdes"], 5)
        self.assertEqual(report["resolved_call_edges"], 9)
        self.assertEqual(report["corruptions_rejected"], 19)
        self.assertIn("no runtime", report["scope"])



class Node115NotionalLargeSortExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-007-node115-notional-large-sort', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _D(dict):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.require(_S('yes'), _S('msg'))
        with self.assertRaisesRegex(ValueError, 'must be an exact dict'):
            tool.check_bytes(_D({'bytes': [], 'relative_relocations': []}), lambda va, n: b'', {})
        with self.assertRaisesRegex(ValueError, 'must be an exact object'):
            tool.direct_target(1, object(), 0x1000, 0x2000)
        with self.assertRaisesRegex(ValueError, 'must be an exact integer'):
            tool.indirect_slot(object(), object(), True, 0x2000)
        self.assertIsNone(tool.require(True, 'msg'))
        self.assertIsNone(tool.check_bytes({'bytes': [], 'relative_relocations': []}, lambda va, n: b'', {}))



if __name__ == "__main__":
    unittest.main()
