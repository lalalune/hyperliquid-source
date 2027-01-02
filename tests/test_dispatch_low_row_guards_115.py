"""RE-010 #3924. Reject redirects including the alternate context's valid collector."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-row-guards'


@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class RowGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('row_guards_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text(encoding='utf-8'))
        cls.records = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))['records']

    def test_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual(len(self.source), 354)
        self.assertEqual(sum(r['equal_non_relocation_bytes'] for r in self.records), 338)
        self.assertEqual([r['router']['caller'] for r in self.records],
                         [0x4e101c8, 0x4e0fe58, 0x4e101fa, 0x4e0fe8a])
        for key in ('symbol', 'tree', 'vector', 'collector_inner'):
            self.assertEqual(len({r[key] for r in self.records}), 4)

    def test_reject_swapped_collector(self):
        for i, record in enumerate(self.records):
            case = self.packet.CASES[i]
            target = bytearray.fromhex(record['target_hex'])
            field, = record['relocations']
            other = self.records[i ^ 1]['relocations'][0]['target_destination']
            off = field['offset']
            struct.pack_into('<i', target, off, other - record['start'] - off - 4)
            self.assertTrue(self.packet.v.compare(bytes.fromhex(record['target_hex']), target,
                                                  [field])['relocation_qualified'])
            for row in [field, dict(field, target_destination=other)]:
                with self.assertRaisesRegex(ValueError, 'wrong destination'):
                    self.packet.validate(case, target, record['start'], row, 'target')

    def test_reject_metadata_and_guard_changes(self):
        for case, record in zip(self.packet.CASES, self.records, strict=True):
            body = bytes.fromhex(record['target_hex'])
            field, = record['relocations']
            for change in (dict(kind=2), dict(width=8), dict(addend=0), dict(symbol='memcpy')):
                with self.assertRaisesRegex(ValueError, 'field metadata'):
                    self.packet.validate(case, body, record['start'], dict(field, **change), 'target')
            for pattern in ('11270000', '66c7035801', '48897308'):
                bad = bytearray(body)
                bad[body.index(bytes.fromhex(pattern))] ^= 1
                self.assertFalse(self.packet.v.compare(body, bad, [field])['relocation_qualified'])
