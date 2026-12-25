"""Check the B-tree row layout rebuilds and the registry rows that use them."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-foundation-btree-rows'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('foundation_btree_rows', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class FoundationBTreeRows(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=13, windows=14, bytes=33930, relocation_fields=476))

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
                packet.compare(self.target, record['start'], code, rows, table[:-1]+b'\x7e')

    def test_both_removal_copies_use_one_function(self):
        names = {r['start']: self.report['functions'][r['function']]['symbol'] for r in self.report['records']}
        self.assertEqual(names[0x35a0ed0], names[0x35abe60])
        self.assertIn('remove_leaf_kv', names[0x35a0ed0])

    def test_value_destructor_has_two_copies(self):
        """The duplicate-key path and the unwind paths call two copies of one destructor, in the node and in the probe."""
        for record in self.report['records']:
            if record['start'] not in (0x4d0aab0, 0x4cae7e0):
                continue
            row = self.report['functions'][record['function']]
            drops = {r['symbol'] for r in row['relocations'] if 'drop_in_place' in r['symbol'] and '5LargeK' in r['symbol']
                     and '3Two' not in r['symbol'] and 'dedup' not in r['symbol']}
            self.assertEqual(len(drops), 2, sorted(drops))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['dependency']), (record['end'], 'rust-alloc'))
            if row['source']['path'].startswith(str(PACKET.relative_to(ROOT))):
                self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
                self.assertEqual(row['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()
