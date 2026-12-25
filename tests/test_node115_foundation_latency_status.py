"""Check the rebuilt per-key latency check, its operands and its registry row."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-foundation-latency-status'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('latency_status', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class LatencyStatus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.record, = cls.report['records']
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def compare(self, code=None, rows=None, table=b'', body=None):
        return packet.compare(self.target, code or self.code, rows or self.record['relocations'], table, body)

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(windows=1, bytes=1194, relocation_fields=21))

    def test_every_changed_code_byte_is_rejected(self):
        masked = {i for r in self.record['relocations'] for i in range(r['offset'], r['offset']+4)}
        self.assertEqual(len(masked), 84)
        self.assertFalse(any(self.code[i] for i in masked))
        body = self.target.body(packet.START)
        for at in set(range(len(self.code)))-masked:
            changed = self.code[:at]+bytes([self.code[at] ^ 1])+self.code[at+1:]
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                self.compare(code=changed, body=body)
        with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
            self.compare(code=self.code[:-1])

    def test_every_moved_operand_is_rejected(self):
        body = self.target.body(packet.START)
        for row in self.record['relocations']:
            at = row['offset']
            for step in (-1, 1, 8):
                value, = struct.unpack_from('<i', body, at)
                moved = body[:at]+struct.pack('<i', value+step)+body[at+4:]
                with self.subTest(offset=at, step=step), self.assertRaises((ValueError, KeyError)):
                    self.compare(body=moved)

    def test_changed_source_operands_and_exception_data_are_rejected(self):
        for i, row in enumerate(self.record['relocations']):
            rows = copy.deepcopy(self.record['relocations'])
            if 'bytes' in row.get('constant', ()):
                first = int(row['constant']['bytes'][:2], 16) ^ 1
                rows[i]['constant']['bytes'] = f"{first:02x}{row['constant']['bytes'][2:]}"
            elif 'constant' in row:
                rows[i]['constant']['file'] = 'other.rs'
            else:
                rows[i]['addend'] += 1
            with self.subTest(offset=row['offset']), self.assertRaises((ValueError, KeyError)):
                self.compare(rows=rows)
        with self.assertRaisesRegex(ValueError, 'exception table'):
            self.compare(table=b'\xff')

    def test_registry_row_uses_the_packet(self):
        row, = [w for w in load_registry(ROOT)['windows']
                if w['target'] == 'node115' and w['start'] < self.record['end'] and w['end'] > packet.START]
        self.assertEqual((row['start'], row['end']), (self.record['start'], self.record['end']))
        row = row.get('prior_candidate') or row
        self.assertEqual(row['source']['path'], str((PACKET/'bodies.bin').relative_to(ROOT)))
        self.assertEqual(row['source']['body_sha256'], sha256(self.code).hexdigest())
        self.assertEqual(row['relocations']['pointer'], ['records', 0, 'relocations'])


if __name__ == '__main__':
    unittest.main()
