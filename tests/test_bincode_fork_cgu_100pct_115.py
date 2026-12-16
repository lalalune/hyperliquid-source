"""Tests for node #115 z_forks/bincode-fork 19/19 (100.00%) CGU identity packet."""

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
    / "RE-005-node115-bincode-fork-cgu-100pct-identity"
)


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "re005_bincode_fork_cgu_100pct_verify", PACKET_DIR / "verify.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cgu100_verify = _load_verify()


class TestBincodeForkCgu100Pct115(unittest.TestCase):
    def test_offline_committed_body_data_tables_and_negative_controls(self) -> None:
        summary = cgu100_verify.verify_all(rebuild=False, self_test=True)
        self.assertEqual(summary["committed"]["windows"], 1)
        self.assertEqual(summary["committed"]["bytes"], 209)
        self.assertEqual(summary["committed"]["raw_equal_bytes"], 189)
        self.assertEqual(summary["tables"]["cgu_fdes"], 19)
        self.assertEqual(summary["tables"]["cgu_bytes"], 7575)
        self.assertEqual(summary["tables"]["integer_types_verified"], 13)
        self.assertEqual(summary["tables"]["decode_error_arms_verified"], 18)
        self.assertEqual(summary["negative_controls_rejected"], 4)

    def test_only_the_reclassified_io_error_drop_can_overlap(self) -> None:
        orig = json.loads((PACKET_DIR / "records.json").read_bytes())["windows"]
        registry = json.loads((REPO_ROOT / "research/byte-windows.json").read_bytes())
        entry, = [r for r in registry["windows"] if r["id"] == "node115-fp-w4-1609960"]
        self.assertEqual(entry["dependency"], "rust-core")
        cgu100_verify.check_disjointness(orig, {"windows": [entry]}, [])
        for mutation in ({"id": "other"}, {"start": entry["start"] + 1}, {"dependency": "rust-std"},
                         {"source": {"body_sha256": "0" * 64}}, {"target_body_sha256": "0" * 64},
                         {"target": "other"}, {"prior_candidate": {}}, {"relocations": []}):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(AssertionError, "overlaps dependency"):
                cgu100_verify.check_disjointness(orig, {"windows": [{**entry, **mutation}]}, [])

    def test_records_schema_and_disjointness(self) -> None:
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["component"], "serialization")
        self.assertEqual(rec["cgu_100pct_audit"]["matched_fdes"], 19)
        self.assertEqual(rec["cgu_100pct_audit"]["total_fdes"], 19)
        self.assertEqual(rec["cgu_100pct_audit"]["matched_bytes"], 7575)
        self.assertEqual(rec["cgu_100pct_audit"]["coverage_pct"], 100.0)
        cgu100_verify.check_disjointness(rec["windows"])



class BincodeForkCgu100pct115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-005-node115-bincode-fork-cgu-100pct-identity', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.check_disjointness(_L([]))
        with self.assertRaises(ValueError):
            tool.verify_all(rebuild=1)
        self.assertIsNone(tool.check_disjointness([]))



if __name__ == "__main__":
    unittest.main()
