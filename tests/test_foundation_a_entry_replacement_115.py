"""Corruption controls for the uncredited #115 replacement entry candidate."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3906-a-entry-replacement'
spec = importlib.util.spec_from_file_location('replacement_proof', PACKET / 'verify.py')
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class EntryReplacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.row, = cls.doc['records']

    def test_full_extents_remain_uncredited(self):
        proof.verify_node(self.node, self.body, self.row)
        self.assertEqual(self.doc['target_sha256'], proof.shared.SHA)
        self.assertEqual(self.doc['credited_windows'], 0)
        self.assertFalse(self.doc['identity'])
        self.assertIsNone(self.doc['total_function_windows'])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        self.assertEqual(index['shards'].count(proof.SHARD), 1)
        window, = json.loads((ROOT / proof.SHARD).read_text())['windows']
        self.assertEqual(window['comparison_mode'], 'extent-mismatch')
        self.assertEqual(window['id'], proof.ID)
        self.assertEqual(window['source']['length'], len(self.body))
        self.assertEqual((window['start'], window['end']), (proof.START, proof.END))
        self.assertNotIn('relocations', window)
        for path in [window['evidence'], window['source']['path']]:
            self.assertEqual(index['evidence_sha256'][path], proof.digest((ROOT / path).read_bytes()))

    def test_every_compiler_byte_and_extent(self):
        for i in range(len(self.body)):
            bad = bytearray(self.body)
            bad[i] ^= 1
            with self.subTest(offset=i), self.assertRaisesRegex(ValueError, 'source hash'):
                proof.verify_node(self.node, bad, self.row)
        for bad in [self.body[:-1], self.body + b'\0']:
            with self.assertRaisesRegex(ValueError, 'source extent'):
                proof.verify_node(self.node, bad, self.row)

    def test_each_target_destination(self):
        original = self.node.body
        for i, _ in proof.FIELDS:
            body = bytearray(original(proof.START))
            body[i] ^= 1
            with self.subTest(offset=i), patch.object(self.node, 'body', lambda a: body if a == proof.START else original(a)):
                with self.assertRaisesRegex(ValueError, 'target references'):
                    proof.verify_node(self.node, self.body, self.row)

    def test_call_order_data_got_and_unwind(self):
        original = self.node.read
        f = self.node.fdes[proof.START]
        for va in [proof.MESSAGE, proof.LOCATION + 8, f['fde'], f['cie'], f['lsda'], proof.DROP, 0x2c4b7f0]:
            def corrupt(a, n, section):
                b = original(a, n, section)
                return bytes([b[0] ^ 1]) + b[1:] if a == va else b
            with self.subTest(va=va), patch.object(self.node, 'read', corrupt):
                with self.assertRaises(ValueError):
                    proof.verify_node(self.node, self.body, self.row)
        for slot in [proof.SLOT, 0x64df4a0]:
            with self.subTest(slot=slot), patch.dict(self.node.relative, {slot: self.node.relative[slot] + 1}):
                with self.assertRaises(ValueError):
                    proof.verify_node(self.node, self.body, self.row)
        original_body = self.node.body
        bad = bytearray(original_body(proof.START))
        bad[0x130] ^= 1  # final replacement store before old-value drop
        with patch.object(self.node, 'body', lambda a: bad if a == proof.START else original_body(a)):
            with self.assertRaisesRegex(ValueError, 'replacement ordering'):
                proof.verify_node(self.node, self.body, self.row)

    def test_no_truncation_or_upgrade_to_match(self):
        for key, value in [('end', proof.END - 1), ('comparison_mode', 'relocation-qualified'),
                           ('relocations', []), ('source_destinations', []), ('callee_sha256', {}),
                           ('target_unwind', {}), ('source_va', self.row['source_va'] + 1)]:
            row = copy.deepcopy(self.row)
            row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.body, row)
        row = dict(self.row, source_length=507, source_sha256=proof.digest(self.body.ljust(507, b'\0')))
        with self.assertRaisesRegex(ValueError, 'source extent'):
            proof.verify_node(self.node, self.body.ljust(507, b'\0'), row)


if __name__ == '__main__':
    unittest.main()
