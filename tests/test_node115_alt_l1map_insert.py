"""Check the rebuilt L1Map::insert bodies, their operands and the registry rows that use them."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-l1map-insert'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_insert', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.target = packet.Target()
        cls.rows = {r['layout']: r for r in cls.report['layouts']}

    def source(self, layout):
        row = self.rows[layout]
        code = (PACKET/'bodies.bin').read_bytes()[row['source_offset']:row['source_offset']+row['length']]
        relocations = [(x['offset'], x['kind'], x['addend'], x['symbol']) for x in row['source_relocations']]
        return code, relocations, bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, (PACKET/'bodies.bin').read_bytes())
        self.assertEqual(report['totals'], dict(layouts=23, windows=43, bytes=52234, relocation_fields=574))

    def test_every_window_has_the_one_shared_bounds_check(self):
        for record in self.report['records']:
            found = [o['location'] for o in record['operands'] if 'location' in o]
            self.assertEqual(found, ['base/src/l1_map/entry.rs:64:17'], hex(record['start']))

    def test_one_changed_byte_is_rejected(self):
        code, relocations, table = self.source('a20_bool')
        masked = {i for r in relocations for i in range(r[0], r[0]+4)}
        at = next(i for i in range(len(code)) if i not in masked)
        changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
        packet.compare(self.target, 0x3cd99f0, code, relocations, table)
        with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
            packet.compare(self.target, 0x3cd99f0, changed, relocations, table)
        with self.assertRaisesRegex(ValueError, 'exception table'):
            packet.compare(self.target, 0x3cd99f0, code, relocations, table[:-1]+b'\xff')

    def test_layouts_are_told_apart(self):
        for layout in self.rows:
            for other, (_, _, windows, controls) in packet.LAYOUTS.items():
                if other != layout:
                    for start in windows+controls:
                        with self.assertRaises(ValueError, msg=(layout, hex(start))):
                            packet.compare(self.target, start, *self.source(layout))

    def test_a_wrong_panic_location_is_rejected(self):
        record = next(r for r in self.report['records'] if r['start'] == 0x3cd99f0)
        operand = next(o for o in record['operands'] if 'location' in o)
        row = next(r for r in self.source('a20_bool')[1] if r[0] == operand['offset'])
        body = bytearray(self.target.body(0x3cd99f0))
        value, = struct.unpack_from('<i', body, row[0])
        struct.pack_into('<i', body, row[0], value+24)
        with self.assertRaises((ValueError, KeyError)):
            packet.resolve(self.target, 0x3cd99f0, bytes(body), row)

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['component']), (record['end'], 'foundation'))
            if row['source']['path'].startswith(str(PACKET.relative_to(ROOT))):
                self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
                self.assertEqual(row['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()
