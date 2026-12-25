"""Check the rebuilt L1Map::insert bodies with entry inlined, their panic locations and their registry rows."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-foundation-l1map-insert-inlined'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_insert_inlined', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapInsertInlined(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.Target()
        cls.new = [r for r in cls.report['records'] if not r['control']]

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(
            functions=24, windows=6, bytes=8062, relocation_fields=90, controls=40))

    def test_any_changed_byte_is_rejected(self):
        for record in self.new:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            for at in range(len(code)):
                if at not in masked:
                    changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
                    with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                        packet.compare(self.target, record['start'], changed, rows, table)

    def test_changed_or_missing_exception_table_is_rejected(self):
        for record in self.new:
            code, rows, table = self.source(record)
            # A complete table: no type table, and a call-site length that covers the rest up to the padding.
            self.assertEqual(table[:3], b'\xff\xff\x01')
            self.assertLessEqual(4+table[3], len(table))
            for at in range(len(table)):
                changed = table[:at]+bytes([table[at] ^ 1])+table[at+1:]
                with self.assertRaisesRegex(ValueError, 'exception table'):
                    packet.compare(self.target, record['start'], code, rows, changed)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, b'')

    def test_location_must_have_the_same_file_line_and_column(self):
        record = self.new[0]
        code, rows, table = self.source(record)
        at = next(i for i, r in enumerate(rows) if 'path' in r.get('constant', ()))
        want = rows[at]['constant']
        self.assertEqual(want, dict(path='src/l1_map/entry.rs', line=64, column=17))
        for change in (dict(path='src/l1_map/mod.rs'), dict(line=60), dict(column=13)):
            changed = [*rows[:at], {**rows[at], 'constant': {**want, **change}}, *rows[at+1:]]
            with self.assertRaises(ValueError):
                packet.compare(self.target, record['start'], code, changed, table)

    def test_source_lines_carry_the_locations(self):
        lines = (PACKET/'src/l1_map/entry.rs').read_text().splitlines()
        self.assertEqual((lines[59], lines[59].index('[')+1), ('        &map[idx].1', 13))
        self.assertEqual((lines[63], lines[63].index('[')+1), ('        &mut map[idx].1', 17))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            if record['control']:
                self.assertNotIn(PACKET.name, row['evidence'])
                continue
            orig = row
            while isinstance(orig.get('prior_candidate'), dict) and PACKET.name not in str(orig.get('evidence', '')):
                orig = orig['prior_candidate']
            self.assertEqual((row['end'], orig['source']['offset']), (record['end'], record['source_offset']))
            self.assertEqual(orig['relocations']['pointer'], ['records', i, 'relocations'])


if __name__ == '__main__':
    unittest.main()
