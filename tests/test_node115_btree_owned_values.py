"""Check the B-tree code for owning values, the two builds it names and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-btree-owned-values'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('btree_owned_values', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class BTreeOwnedValues(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=25, windows=34, bytes=87246, relocation_fields=1204))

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

    def test_node_has_both_builds_of_one_function(self):
        names = {r['start']: self.report['functions'][r['function']]['symbol'].split('/', 1)
                 for r in self.report['records']}
        self.assertEqual(names[0x1c97a60][1], names[0x34bf110][1])
        self.assertEqual((names[0x1c97a60][0], names[0x34bf110][0]), ('limit70', 'default'))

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
