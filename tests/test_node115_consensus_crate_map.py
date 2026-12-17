"""Targeted tests for RE-008-node115-consensus-crate-map and node115-consensus."""

from __future__ import annotations

import os

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
PACKET_DIR = ROOT / "research/work-items/RE-008-node115-consensus-crate-map"
VERIFY_PY = PACKET_DIR / "verify.py"
RECORDS_JSON = PACKET_DIR / "records.json"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"


def load_verify_module():
    spec = importlib.util.spec_from_file_location("re008_consensus_crate_map_verify", VERIFY_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.dont_write_bytecode", True):
        spec.loader.exec_module(mod)
    return mod


class TestNode115ConsensusCrateMap(unittest.TestCase):
    def test_live_binary_verification_and_negative_controls(self) -> None:
        mod = load_verify_module()
        summary = mod.verify_all(generate=False)
        self.assertEqual(summary["source_files_mapped"], 17)
        self.assertEqual(summary["locations_mapped"], 115)
        self.assertGreaterEqual(summary["distinct_fdes_mapped"], 40)
        self.assertEqual(summary["core_functions_verified"], 8)
        self.assertEqual(summary["windows_verified"], 5)
        self.assertEqual(summary["facts_verified"], 6)
        self.assertEqual(summary["negative_controls_passed"], 6)

    def test_manifest_covers_all_packet_files(self) -> None:
        self.assertTrue(MANIFEST.exists())
        lines = [ln.strip() for ln in MANIFEST.read_text(encoding="utf-8").splitlines() if ln.strip()]
        listed = {}
        for line in lines:
            digest, name = line.split("  ", 1)
            listed[name] = digest
            actual = hashlib.sha256((PACKET_DIR / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"digest mismatch for {name}")
        self.assertEqual(set(listed.keys()), {"README.md", "records.json", "verify.py"})

    def test_records_cover_every_expected_consensus_module(self) -> None:
        records = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        paths = [f["path"] for f in records["inventory"]["files"]]
        self.assertIn("node/src/consensus/state.rs", paths)
        self.assertIn("node/src/consensus/signed.rs", paths)
        self.assertIn("node/src/consensus/validator_set.rs", paths)
        self.assertIn("node/src/consensus/validator_stakes.rs", paths)
        self.assertIn("node/src/consensus/timer.rs", paths)
        self.assertEqual(len(paths), 17)

    def test_no_pycache_in_packet_dir(self) -> None:
        self.assertFalse((PACKET_DIR / "__pycache__").exists())



class Node115ConsensusCrateMapExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-008-node115-consensus-crate-map', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _D(dict):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.check_facts(_D({}))
        with self.assertRaises(ValueError):
            tool.run_negative_controls(_D({}))
        with self.assertRaises(ValueError):
            tool._find_insn(_D({'name': 'w', 'insns': []}), _S('0x1'))
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.verify_all(generate=1)
        with self.assertRaises(ValueError):
            tool.ElfImage(_S('/nonexistent'))
        self.assertEqual(tool._find_insn({'name': 'w', 'insns': [{'va': '0x1'}]}, '0x1'), {'va': '0x1'})



if __name__ == "__main__":
    unittest.main()
