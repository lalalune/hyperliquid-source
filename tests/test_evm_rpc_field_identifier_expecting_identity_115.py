"""RE-011: node #115 evm-rpc field-identifier expecting byte identity (0x174c730, 0x17577e0)."""

from __future__ import annotations
import os

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-node115-evm-rpc-field-identifier-expecting-identity"
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"


def _load():
    spec = importlib.util.spec_from_file_location("re011_evm_rpc_field_identifier_expecting", PACKET / "verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(BINARY.exists(), "node #115 binary required")
class EvmRpcFieldIdentifierExpectingIdentity115(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load()
        cls.target = cls.mod.Target()
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_live_rebuild_matches_both_complete_fdes(self) -> None:
        self.mod.verify(self.doc, self.blob, self.target, build=True)
        self.assertEqual(self.doc["component"], "evm-rpc")
        self.assertEqual(self.doc["summary"], {
            "windows": 2, "target_bytes": 50, "raw_equal_windows": 0,
            "relocation_qualified_windows": 2, "unmatched_windows": 0,
            "raw_equal_bytes": 42, "relocation_bytes": 8,
        })
        spans = [(r["start"], r["end"]) for r in self.doc["records"]]
        self.assertEqual(spans, [(0x174C730, 0x174C749), (0x17577E0, 0x17577F9)])
        for rec in self.doc["records"]:
            self.assertEqual(rec["non_relocation_difference_offsets"], [])
            self.assertEqual([r["offset"] for r in rec["relocations"]], [14])

    def test_text_and_vtable_slots_are_authenticated(self) -> None:
        first, second = (r["data_checks"] for r in self.doc["records"])
        self.assertEqual(sum("slot" in c for c in first), 3)
        self.assertEqual(sum("slot" in c for c in second), 1)
        for checks in (first, second):
            self.assertEqual(sum("rip_at" in c for c in checks), 1)

    def test_negative_controls_are_rejected(self) -> None:
        self.assertEqual(self.mod.negative_controls(self.doc, self.blob, self.target), 5)



class EvmRpcFieldIdentifierExpectingIdentity115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-011-node115-evm-rpc-field-identifier-expecting-identity', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.sha(_B(b'x'))
        with self.assertRaises(ValueError):
            tool.reloc_rows(_B(b'ab'), _B(b'ab'), _L([]))
        with self.assertRaises(ValueError):
            tool.summarize(_L([]))
        self.assertEqual(len(tool.sha(b'x')), 64)
        self.assertEqual(tool.reloc_rows(b'ab', b'ab', []), [])
        self.assertEqual(tool.summarize([])['windows'], 0)



if __name__ == "__main__":
    unittest.main()
