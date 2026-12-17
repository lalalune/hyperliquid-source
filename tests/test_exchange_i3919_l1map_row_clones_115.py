"""Check the rebuilt row copies of L1Map-holding deques, their constants and the registry rows that use them."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-010-i3919-exchange-l1map-row-clones'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_row_clones', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapRowClones(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(functions=40, windows=75, bytes=54490, relocation_fields=983))

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], changed, rows, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, table[:-1]+b'\x7e' if table else b'\x7e')

    def test_one_symbol_cannot_reach_two_places(self):
        rejected = 0
        for record in self.report['records']:
            code, rows, table = self.source(record)
            calls = {}
            for i, (row, operand) in enumerate(zip(rows, record['operands'], strict=True)):
                if row['symbol'] != 'constant' and row['kind'] == 4 and 'imported' not in operand:
                    calls.setdefault((operand['destination'], row['addend']), i)
            if len(calls) < 2:
                continue
            first, second = list(calls.values())[:2]
            merged = [{**r, 'symbol': rows[first]['symbol']} if i == second else r for i, r in enumerate(rows)]
            with self.assertRaisesRegex(ValueError, 'one symbol to two places'):
                packet.compare(self.target, record['start'], code, merged, table)
            rejected += 1
        self.assertGreater(rejected, 0)

    def test_windows_do_not_overlap(self):
        ends = [(r['start'], r['end']) for r in self.report['records']]
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            if row['source']['path'].startswith(str(PACKET.relative_to(ROOT))):
                pointer = row['relocations'] and row['relocations']['pointer']
                self.assertEqual(pointer, ['records', i, 'relocations'] if record['relocations'] else None)
                self.assertEqual(row['source']['offset'], record['source_offset'])
                self.assertIn(row['dependency'], ('rust-core', 'rust-alloc'))


if __name__ == '__main__':
    unittest.main()
