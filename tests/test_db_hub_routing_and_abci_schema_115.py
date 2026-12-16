"""Tests for RE-009-node115-db-hub-routing-and-abci-schema."""

from __future__ import annotations
import os

import importlib.util
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT
    / "research"
    / "work-items"
    / "RE-009-node115-db-hub-routing-and-abci-schema"
)
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"


def _load_verify():
    spec = importlib.util.spec_from_file_location("re009_db_hub_abci_verify", PACKET_DIR / "verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(BINARY_PATH.exists(), "node #115 binary required")
class DbHubRoutingAndAbciSchema115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_verify()
        cls.data = BINARY_PATH.read_bytes()
        cls.records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))

    def test_committed_records_verify_against_node115(self) -> None:
        self.mod.verify_records(self.records, self.data)
        self.assertEqual(len(self.records["db_hub_routing"]["entries"]), 29)
        self.assertEqual(
            self.records["hash_signature_tracker_schema"]["wire_fields"],
            ["tracker", "qrs", "highest_quorum_height", "htm", "adu", "h"],
        )

    def test_records_match_deterministic_builder(self) -> None:
        rebuilt = self.mod.build_records(self.data)
        self.assertEqual(rebuilt, self.records)

    def test_all_six_negative_controls_are_rejected(self) -> None:
        rejected = self.mod.run_negative_controls(self.records, self.data)
        self.assertEqual(rejected, 6)



class DbHubRoutingAndAbciSchema115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-009-node115-db-hub-routing-and-abci-schema', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.parse_elf_sections(_B(b'\x00' * 64))
        with self.assertRaises(ValueError):
            tool.read_section_bytes(_B(b'abcd'), _D({'.text': (0, 0, 4)}), _S('.text'), True, 2)
        self.assertEqual(tool.read_section_bytes(b'abcd', {'.text': (0, 0, 4)}, '.text', 0, 2), b'ab')
        self.assertEqual(tool.parse_elf_sections(b'\x00' * 64), {})



if __name__ == "__main__":
    unittest.main()
