"""Static verification tests for RE-009-node115-expected-root-provenance."""
import os
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-expected-root-provenance"
SPEC = importlib.util.spec_from_file_location("verify_expected_root_115", PACKET / "verify.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class ExpectedRootProvenance115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.sections, cls.bounds, cls.fde_sorted, cls.fde_starts = MOD.load_elf(
            ROOT / MOD.TARGET_REL, check_digest=True
        )
        cls.record = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))

    def test_committed_records_verify_against_pinned_node115(self):
        stats = MOD.verify_record_dict(
            self.data, self.sections, self.bounds, self.fde_sorted, self.fde_starts, self.record
        )
        self.assertEqual(stats["fdes"], 15)
        self.assertEqual(stats["anchors"], 85)
        self.assertEqual(stats["direct_calls"], 28)
        self.assertEqual(stats["census_0x3e50"], 27)

    def test_records_match_deterministic_builder(self):
        self.assertEqual(self.record, MOD.build_records())

    def test_all_eight_negative_controls_are_rejected(self):
        rejected = MOD.run_negative_controls(
            self.data, self.sections, self.bounds, self.fde_sorted, self.fde_starts, self.record
        )
        self.assertEqual(rejected, 8)



class ExpectedRootProvenance115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-009-node115-expected-root-provenance', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _L(list):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.load_elf(_S('/nonexistent'), check_digest=1)
        with self.assertRaises(ValueError):
            tool.read_section_bytes(_B(b'abcd'), _D({'.text': {'address': 0, 'size': 4, 'offset': 0}}), _S('.text'), True, 2)
        with self.assertRaises(ValueError):
            tool.enclosing_fde(_L([(0, 10)]), _L([0]), True)
        self.assertEqual(tool.read_section_bytes(b'abcd', {'.text': {'address': 0, 'size': 4, 'offset': 0}}, '.text', 0, 2), b'ab')
        self.assertEqual(tool.enclosing_fde([(0, 10)], [0], 5), (0, 10))



if __name__ == "__main__":
    unittest.main()
