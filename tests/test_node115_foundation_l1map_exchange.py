"""Check the rebuilt read-then-write use of L1Map::entry."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-foundation-l1map-exchange'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_exchange', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapExchange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(functions=1, windows=2, bytes=578, relocation_fields=18))

    def test_any_changed_byte_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            for at in range(len(code)):
                if at not in masked:
                    changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
                    with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                        packet.compare(self.target, record['start'], changed, rows, table)

    def test_added_exception_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, _ = self.source(record)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, b'\xff')

    def test_locations_must_have_the_same_file_line_and_column(self):
        record = self.report['records'][0]
        code, rows, table = self.source(record)
        places = [i for i, r in enumerate(rows) if 'path' in r.get('constant', ())]
        self.assertEqual([rows[i]['constant'] for i in places],
                         [dict(path='src/l1_map/entry.rs', line=64, column=17),
                          dict(path='src/l1_map/entry.rs', line=60, column=13)])
        for at in places:
            for change in (dict(path='src/l1_map/mod.rs'), dict(line=61), dict(column=14)):
                row = {**rows[at], 'constant': {**rows[at]['constant'], **change}}
                with self.assertRaises(ValueError):
                    packet.compare(self.target, record['start'], code, [*rows[:at], row, *rows[at+1:]], table)

    def test_source_lines_carry_the_locations(self):
        lines = (PACKET/'src/l1_map/entry.rs').read_text(encoding='utf-8').splitlines()
        self.assertEqual((lines[59], lines[59].index('[')+1), ('        &map[idx].1', 13))
        self.assertEqual((lines[63], lines[63].index('[')+1), ('        &mut map[idx].1', 17))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            row = row.get('prior_candidate') or row
            self.assertEqual((row['end'], row['source']['offset']), (record['end'], record['source_offset']))
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])


if __name__ == '__main__':
    unittest.main()
