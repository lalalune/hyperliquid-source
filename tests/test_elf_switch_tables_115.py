import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-switch-tables'
spec = importlib.util.spec_from_file_location('switch_tables', PACKET / 'replay.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class SwitchTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PACKET / 'records.json').read_text())

    def test_exact_fdes_and_tables(self):
        result, bodies = audit.replay(self.data['sources'])
        self.assertEqual(result, self.data)
        self.assertEqual(bodies, (PACKET / 'linked.bin').read_bytes())
        rows = result['records']
        self.assertEqual(sum(r['comparison']['raw_equal_bytes'] for r in rows), 609)
        self.assertEqual(sum(len(r['slots']) for r in rows), 8)
        self.assertEqual(sum(len(r['literals']) for r in rows), 198)
        self.assertEqual(sum(len(r['literals']) for r in rows if r['probe'].endswith('_direct')), 42)
        self.assertEqual(len(rows[0]['literals']), 12)

    def test_reorder_same_length(self):
        labels = self.data['sources']['stream']['labels']
        self.assertEqual(labels, self.data['sources']['stream_direct']['labels'])
        src = dict(self.data['sources'])
        changed = list(labels)
        i, j = next((i, j) for i in range(len(labels)) for j in range(i)
                    if len(labels[i]) == len(labels[j]))
        changed[i], changed[j] = changed[j], changed[i]
        src['stream_direct'] = dict(src['stream_direct'], labels=changed)
        with self.assertRaisesRegex(ValueError, 'literal'):
            audit.replay(src)

    def test_moved_table_changes_code(self):
        src = self.data['sources']['initiator']
        expected = audit.place(src, 0x15eae00, 0x46a848, 0x46a860)
        moved = audit.place(src, 0x15eae00, 0x46a848, 0x46a864)
        self.assertEqual([i for i in range(47) if expected[i] != moved[i]], [20])
        with self.assertRaisesRegex(ValueError, 'nonzero PC32'):
            audit.place(dict(src, text=expected.hex()), 0x15eae00, 0x46a848, 0x46a860)

    def test_missing_and_redirected_rela(self):
        memory = {0: struct.pack('<Q', 3), 8: bytes(8), 16: b'Foo', 19: b'Bar'}
        def read(section, va, length):
            return memory[va][:length]

        def check(rel):
            return audit.check_table(['Foo'], True, 0, 8, read, rel)

        self.assertEqual(check({8: (8, 16)}), [16])
        for rel in ({}, {8: (6, 16)}, {8: (8, 19)}):
            with self.assertRaises(ValueError):
                check(rel)
        memory[0] = struct.pack('<Q', 4)
        with self.assertRaisesRegex(ValueError, 'length table'):
            check({8: (8, 16)})

    def test_signed_base_relative_offsets(self):
        memory = {0: struct.pack('<QQ', 1, 1), 16: b'A', 17: b'B',
                  32: struct.pack('<i', -16), 36: struct.pack('<i', -15)}
        def read(section, va, length):
            return memory[va][:length]

        self.assertEqual(audit.check_table(['A', 'B'], False, 0, 32, read, {}), [16, 17])
