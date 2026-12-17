"""Check the rebuilt derived ordering, its switch tables, its calls and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-alt-vote-ordering'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('vote_ordering', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


def compared_type(symbol):
    """The symbol up to the trait, without the impl number: `cmp` and `partial_cmp` of one type agree."""
    return symbol.split('NtNtCsgEmfK2I1SDS_4core3cmp')[0].split('_Nt13vote_ordering', 1)[-1]


class VoteOrdering(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=38, windows=264, bytes=141712, relocation_fields=1470))

    def test_one_changed_byte_is_rejected(self):
        for record in self.report['records'][::20]:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], code[:at]+bytes([code[at] ^ 1])+code[at+1:], rows, table)

    def test_every_switch_entry_is_compared(self):
        seen = set()
        for record in self.report['records']:
            if record['function'] in seen:
                continue
            code, rows, table = self.source(record)
            for i, row in enumerate(rows):
                entries = row.get('constant', {}).get('switch')
                if not entries:
                    continue
                seen.add(record['function'])
                for at in (0, len(entries)//2, len(entries)-1):
                    other = [e+(j == at) for j, e in enumerate(entries)]
                    changed = [*rows[:i], {**row, 'constant': dict(switch=other)}, *rows[i+1:]]
                    with self.assertRaisesRegex(ValueError, 'other switch table'):
                        packet.compare(self.target, record['start'], code, changed, table)
        lengths = sorted(len(r['constant']['switch']) for f in seen for r in self.report['functions'][f]['relocations']
                         if 'switch' in r.get('constant', {}))
        self.assertEqual(lengths[-4:], [13, 18, 113, 113])

    def test_calls_between_windows_reach_the_named_type(self):
        functions, at = self.report['functions'], {r['start']: r for r in self.report['records']}
        same = twin = 0
        for record in self.report['records']:
            for row, operand in zip(functions[record['function']]['relocations'], record['operands'], strict=True):
                called = at.get(int(operand.get('destination', '0'), 16))
                if called is None or 'constant' in row:
                    continue
                wanted, found = row['symbol'].split('#')[0], functions[called['function']]['symbol']
                if wanted == found:
                    same += 1
                elif 'SliceOrd7compare' in wanted:
                    self.assertIn('SlicePartialOrd15partial_compare', found)
                    self.assertIn('6action4User', wanted)
                    self.assertIn('6action4User', found)
                    twin += 1
                else:
                    self.assertEqual(compared_type(wanted), compared_type(found))
                    twin += 1
        self.assertEqual((same, twin), (155, 31))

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
