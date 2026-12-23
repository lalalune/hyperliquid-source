"""Check the B-tree copy rebuilds and the registry rows that use them."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-foundation-btree-clones'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('foundation_btree_clones', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class FoundationBTreeClones(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=8, windows=12, bytes=15191, relocation_fields=335))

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

    def test_copies_of_one_layout_use_one_function(self):
        """Every group of node functions that one source function explains, checked against the node bytes again."""
        groups = {}
        for record in self.report['records']:
            groups.setdefault(record['function'], []).append(record['start'])
        self.assertEqual(sorted(sorted(g) for g in groups.values() if len(g) > 1), [
            [0x245d980, 0x5215300], [0x24668a0, 0x52133e0, 0x522ea30], [0x2468590, 0x522dd50]])
        for starts in groups.values():
            self.assertEqual(len({len(self.target.body(s)) for s in starts}), 1)

    def test_copy_calls_itself_for_child_nodes(self):
        for record in self.report['records']:
            row = self.report['functions'][record['function']]
            own = [r for r in row['relocations'] if r['symbol'] == row['symbol'].split('/', 1)[-1]]
            self.assertTrue(own, hex(record['start']))
            body = self.target.body(record['start'])
            for r in own:
                at = int.from_bytes(body[r['offset']:r['offset']+4], 'little', signed=True)
                self.assertEqual(record['start']+r['offset']+at-r['addend'], record['start'])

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
