"""Check the rebuilt derived `Clone` code of the vote actions, their switch tables and the registry rows."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-vote-clones'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('vote_clones', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class VoteClones(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=18, windows=75, bytes=77205, relocation_fields=1538))

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records'][::6]:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], code[:at]+bytes([code[at] ^ 1])+code[at+1:], rows, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, table[:-1]+b'\x7e' if table else b'\x7e')

    def test_every_switch_table_is_compared(self):
        lengths = {}
        for record in self.report['records']:
            code, rows, table = self.source(record)
            for i, row in enumerate(rows):
                entries = row.get('constant', {}).get('switch')
                if not entries or record['function'] in lengths:
                    continue
                lengths[record['function']] = len(entries)
                changed = [*rows[:i], {**row, 'constant': dict(switch=[*entries[:-1], entries[-1]+1])}, *rows[i+1:]]
                with self.assertRaisesRegex(ValueError, 'other switch table'):
                    packet.compare(self.target, record['start'], code, changed, table)
        self.assertEqual(len(lengths), 5)

    def test_calls_between_windows_reach_the_named_function(self):
        functions = {r['start']: self.report['functions'][r['function']] for r in self.report['records']}
        checked = 0
        for record in self.report['records']:
            rows = {r['offset']: r for r in self.report['functions'][record['function']]['relocations']}
            for operand in record['operands']:
                reached = functions.get(int(operand.get('destination', '0x0'), 16))
                if reached and rows[operand['offset']].get('symbol'):
                    checked += 1
                    self.assertEqual(rows[operand['offset']]['symbol'], reached['symbol'].split('~')[0])
        self.assertEqual(checked, 46)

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


if __name__ == '__main__':
    unittest.main()
