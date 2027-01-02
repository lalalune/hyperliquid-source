"""Offline controls for clean TWAP/schedule/USD-class expectation bodies."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-005-node115-wire-high-payload-expecting'
spec = importlib.util.spec_from_file_location('wire_high_expecting', P / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PayloadExpecting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((P / 'records.json').read_text(encoding='utf-8'))
        cls.raw = (P / 'bodies.bin').read_bytes()
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if m.v.sha(data) != m.v.SHA or cls.doc['target_sha256'] != m.v.SHA:
            raise ValueError('target digest')
        cls.node = m.v.Image(data, True)

    def test_complete_compiled_bodies_and_target_extents(self):
        self.assertEqual(len(self.raw), 125)
        self.assertEqual(len(self.doc['records']), 9)
        for r in self.doc['records']:
            self.assertGreaterEqual(r['start'], m.v.FLOOR)
            x = self.raw[r['source_offset']:r['source_offset'] + 25]
            y = self.node.body(r['start'])
            self.assertEqual(m.v.sha(x), r['source_body_sha256'])
            self.assertEqual(m.v.sha(y), r['target_body_sha256'])
            self.assertEqual(self.node.frames[r['start']]['end'], r['end'])
            self.assertEqual(m.v.equal_code(x, y, r['relocations']), r['comparison'])
            self.assertEqual(r['comparison']['equal_non_relocation_bytes'], 21)
            self.assertEqual(self.node.unwind(r['start']), r['unwind'])
            self.assertEqual(len(r['controls']), 10)

    def test_missing_expected_vtable(self):
        with self.assertRaisesRegex(ValueError, 'zero-sized visitor Expected vtable'):
            m.vtables(self.node, -1)

    def test_relocation_destinations_and_full_literals(self):
        for r in self.doc['records']:
            x = self.raw[r['source_offset']:r['source_offset'] + 25]
            y = self.node.body(r['start'])
            m.fields(x, r['relocations'], r['name'])
            m.fields(y, r['relocations'], r['name'])
            f, = r['relocations']
            self.assertEqual(m.v.dest(x, r['source_va'], 14), r['literal']['compiled'])
            self.assertEqual(f['value'] + f['addend'] + 4, r['literal']['compiled'])
            self.assertEqual(m.v.dest(y, r['start'], 14), r['literal']['target'])
            expected = ('struct ' + r['name']).encode()
            self.assertEqual(self.node.at(r['literal']['target'], len(expected), '.rodata'), expected)
            self.assertEqual(m.vtables(self.node, r['start']), r['vtables']['target'])

    def test_extent_kind_width_and_dispatch_controls(self):
        r = self.doc['records'][0]
        x = self.raw[:25]
        with self.assertRaises(ValueError):
            m.fields(x[:-1], r['relocations'], r['name'])
        with self.assertRaises(ValueError):
            m.fields(x, [], r['name'])
        for key, bad in [('kind', 4), ('width', 8), ('offset', 13)]:
            fields = copy.deepcopy(r['relocations'])
            fields[0][key] = bad
            with self.assertRaises(ValueError):
                m.fields(x, fields, r['name'])
        for offset in (0, 10, 19, 24):
            changed = x[:offset] + bytes([x[offset] ^ 1]) + x[offset + 1:]
            with self.assertRaises(ValueError):
                m.fields(changed, r['relocations'], r['name'])

    def test_same_length_wrong_type_is_not_identified_by_masked_code(self):
        wrong = self.doc['wrong_name']
        x = bytes.fromhex(wrong['body'])
        y = self.node.body(0x53d6470)
        self.assertEqual(m.v.equal_code(x, y, wrong['relocations']), wrong['comparison'])
        self.assertTrue(wrong['comparison']['relocation_qualified'])
        self.assertEqual(struct.unpack_from('<I', x, 19)[0], len(wrong['literal']))
        self.assertEqual(len(wrong['literal']), len('struct TwapOrderAction'))
        self.assertNotEqual(wrong['literal'], 'struct TwapOrderAction')

    def test_source_inputs_and_prior_credit(self):
        for path, digest in self.doc['source_inputs'].items():
            self.assertEqual(m.v.sha((ROOT / path).read_bytes()), digest, path)
        self.assertNotIn('registry+', (P / 'Cargo.lock').read_text(encoding='utf-8'))
        prior = json.loads((P / 'prior-windows.json').read_text(encoding='utf-8'))['windows']
        self.assertEqual({r['start'] for r in prior}, {r['start'] for r in self.doc['records']})
        self.assertTrue(all('placed.bin' in r['source']['path'] for r in prior))


if __name__ == '__main__':
    unittest.main()
