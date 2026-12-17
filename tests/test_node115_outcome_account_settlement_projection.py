#!/usr/bin/env python3
"""Target-bound controls for the outcome-account-settlement-projection static research packet."""
import importlib.util
import json
from pathlib import Path
import os
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-outcome-account-settlement-projection'


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PACKET / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NativeEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load('outcome_account_settlement_projection_verify', 'verify.py')
        previous = sys.modules.get('verify')
        sys.modules['verify'] = cls.verify
        try:
            cls.relations = load('outcome_account_settlement_projection_relations', 'relations.py')
        finally:
            if previous is None:
                sys.modules.pop('verify', None)
            else:
                sys.modules['verify'] = previous
        cls.data = cls.verify.TARGET.read_bytes()

    def test_native_body_source_locations_call_bindings_and_incoming_sites(self):
        actual = self.verify.build(self.data)
        self.assertEqual(actual, json.loads((PACKET / 'records.json').read_text()))
        self.assertEqual(actual['measured_bytes'], 10081)
        self.assertEqual(len(actual['bodies']), 6)

    def test_instruction_source_relocation_and_unwind_corruption_guards(self):
        actual = self.verify.controls(self.data)
        self.assertEqual(actual, json.loads((PACKET / 'controls.json').read_text()))
        self.assertEqual(len(actual['rejected']), 67)
        self.assertFalse(actual['survived'])

    def test_whole_image_body_and_native_export_guards_are_independent(self):
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            self.verify.build(self.data[:-1])
        changed = bytearray(self.data)
        changed[self.verify.Image(changed).off(0x38da9e0)] ^= 1
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            self.verify.build(changed)
        with self.assertRaisesRegex(ValueError, 'body digest'):
            self.verify.observe(changed, exports=False)
        with self.assertRaisesRegex(ValueError, 'export bytes'):
            self.verify.observe(changed, body_hashes=False)

    def test_operand_derived_relations_and_counterfactuals(self):
        actual = self.relations.evaluate(self.data)
        self.assertEqual(actual, json.loads((PACKET / 'relations.json').read_text()))
        self.assertGreaterEqual(len(actual['counterfactuals']), 3)



class Node115OutcomeAccountSettlementProjectionExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-001-node115-outcome-account-settlement-projection', 'verify.py'))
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
            tool.sha(_B(b'abcd'))
        with self.assertRaises(ValueError):
            tool.require(_S('yes'), _S('msg'))
        with self.assertRaises(ValueError):
            tool.encoded(_D({'a': 1}))
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.observe(b'abcd', body_hashes=1)
        self.assertEqual(tool.sha(b'abcd'), tool.sha(b'abcd'))
        self.assertIsNone(tool.require(True, 'msg'))
        self.assertEqual(tool.encoded({'a': 1}), '{\n  "a": 1\n}\n')



if __name__ == '__main__':
    unittest.main()
