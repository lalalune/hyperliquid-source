"""Static controls for GroupingSerde and its priority payload in node #115."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-low-grouping'
SPEC = importlib.util.spec_from_file_location('wire_grouping', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class GroupingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V.V.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.archive = (PACKET / 'rebuilt.bin').read_bytes()
        cls.record = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))

    def test_orders_and_dispatch(self):
        V.replay(self.node, self.archive, self.record)
        self.assertEqual(self.record['direct_sizes'], [234, 234])
        self.assertEqual(len(set(w['linked_start'] for w in self.record['windows'])), 2)

    def test_wrong_kind(self):
        for i in range(10):
            doc = copy.deepcopy(self.record)
            doc['windows'][0]['relocations'][i]['kind'] = 9
            with self.assertRaisesRegex(ValueError, 'RELA shape'):
                V.replay(self.node, self.archive, doc)

    def test_swapped_names_and_call(self):
        for va, (_, _, table) in V.CASES.items():
            body = self.node.body(va)
            for off, dst in [(230, V.operand(body, va, 102)), (185, va)]:
                bad = bytearray(body)
                struct.pack_into('<i', bad, off, dst-va-off-4)
                with self.assertRaises(ValueError):
                    V.bindings(self.node, va, bad, table, V.HELPER)

    def test_priority_literal(self):
        read = self.node.read

        def changed(section, addr, length):
            if section == '.rodata' and length == 12:
                return b'PriorityFake'
            return read(section, addr, length)

        with patch.object(self.node, 'read', changed), self.assertRaisesRegex(ValueError, 'priority literal'):
            V.priority(self.node, V.HELPER)

    def test_short_archive_and_swapped_table(self):
        with self.assertRaisesRegex(ValueError, 'provenance'):
            V.replay(self.node, self.archive[:-1], self.record)
        for va, (_, _, table) in V.CASES.items():
            entries = struct.pack('<4i', *(va+d-table for d in [21, 70, 198, 119]))
            body = self.node.body(va)
            with patch.object(self.node, 'read', return_value=entries), self.assertRaisesRegex(ValueError, 'jump'):
                V.bindings(self.node, va, body, table, V.HELPER)
