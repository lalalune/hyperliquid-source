import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-relro-lsda'
spec = importlib.util.spec_from_file_location('elf_relro_lsda', PACKET / 'census.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class Layout(unittest.TestCase):
    def test_static_replay(self):
        record, targets = audit.census()
        self.assertEqual(record, json.loads((PACKET / 'records.json').read_text(encoding='utf-8')))
        self.assertEqual(sum(record['slot_roles'].values()), 28236)
        self.assertEqual(len(targets), 13973)
        classes = record['classes']
        self.assertEqual(sum(row['bytes'] for row in classes.values()), 2900276)
        self.assertEqual(sum(classes[k]['sites'] for k in ('relro', 'other_fde')), 400843)
        self.assertEqual({row[1] for row in record['typed_sites']}, {None, 0x60bedc0})

    def test_neighbor_drop_not_method(self):
        raw = struct.pack('<8Q', 0, 24, 8, 0, 0, 16, 8, 0)
        slots = {0: 1, 24: 2, 32: 3, 56: 4}
        tables, roles, adjacent = audit.headers(raw, 0, 64, slots, slots)
        self.assertEqual(adjacent, [[0, 32]])
        self.assertEqual(roles[32], ('drop', 32))
        self.assertEqual(len(tables), 2)
        self.assertNotIn(32, audit.headers(raw, 0, 64, slots, set(slots) | {40})[0])
        corrupt = bytearray(raw)
        corrupt[48] = 3
        self.assertNotIn(32, audit.headers(corrupt, 0, 64, slots, slots)[0])

    def test_signed_links(self):
        self.assertEqual(audit.chain(bytes.fromhex('0100007d'), 0, 4, 3), (0, 1))
        for bad in ('017f', '017e', '0101', '0300', '0180'):
            with self.assertRaises(ValueError):
                audit.chain(bytes.fromhex(bad), 0, 2, 1)

    def test_bad_table(self):
        for bad in ('ffff010500040000', 'ffff010400040101', 'ff9b7f0100', 'ffff0200'):
            raw = bytes.fromhex(bad)
            with self.assertRaises(ValueError):
                audit.decode(raw, 0, len(raw))
