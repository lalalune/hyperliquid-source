#!/usr/bin/env python3
"""Target-bound controls for the account-decoder-admission static research packet."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-account-decoder-admission'


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PACKET / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NativeEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load('account_decoder_admission_verify', 'verify.py')
        previous = sys.modules.get('verify')
        sys.modules['verify'] = cls.verify
        try:
            cls.relations = load('account_decoder_admission_relations', 'relations.py')
        finally:
            if previous is None:
                sys.modules.pop('verify', None)
            else:
                sys.modules['verify'] = previous
        cls.data = cls.verify.TARGET.read_bytes()

    def test_private_edits_are_snapshotted_before_indexing(self):
        va = 0x3262b90
        original = self.verify.Image(self.data)
        self.assertIs(original.data, self.data)
        edited = bytearray(self.data)
        with self.assertRaisesRegex(ValueError, 'immutable bytes'):
            self.verify.build(edited)
        snapshot = self.verify.Image(edited)
        self.assertIs(type(snapshot.data), bytes)
        offset = original.off(va)
        edited[offset] ^= 1
        self.assertEqual(snapshot.get(va, 1), original.get(va, 1))
        del snapshot
        self.assertEqual(self.verify.Image(edited).get(va, 1),
                         bytes(edited[offset:offset + 1]))
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            self.verify.build(bytes(edited))

    def test_image_rejects_other_buffer_types(self):
        class Derived(bytearray):
            pass

        for other in (Derived(self.data), memoryview(self.data)):
            with self.subTest(kind=type(other).__name__), self.assertRaises(ValueError):
                self.verify.Image(other)

    def test_native_body_source_locations_call_bindings_and_incoming_sites(self):
        actual = self.verify.build(self.data)
        self.assertEqual(actual, json.loads((PACKET / 'records.json').read_text()))
        self.assertEqual(actual['measured_bytes'], 6374)
        self.assertEqual(len(actual['bodies']), 2)

    def test_instruction_source_relocation_and_unwind_corruption_guards(self):
        actual = self.verify.controls(self.data)
        self.assertEqual(actual, json.loads((PACKET / 'controls.json').read_text()))
        self.assertEqual(len(actual['rejected']), 42)
        self.assertFalse(actual['survived'])

    def test_whole_image_body_and_native_export_guards_are_independent(self):
        with self.assertRaisesRegex(ValueError, 'wrong node115'):
            self.verify.build(self.data[:-1])
        changed = bytearray(self.data)
        changed[self.verify.Image(changed).off(0x3262b90)] ^= 1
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


if __name__ == '__main__':
    unittest.main()
