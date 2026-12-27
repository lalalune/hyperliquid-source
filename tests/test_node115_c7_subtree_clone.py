"""Check the rebuilt value clone 0x51f9480 of BTreeMap<[u64; 4], C7> and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-010-node115-c7-subtree-clone'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402
spec = importlib.util.spec_from_file_location('c7_subtree_clone', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class C7SubtreeClone(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=1, windows=1, bytes=499, relocation_fields=13))
        self.assertEqual([(r['start'], r['end']) for r in report['records']], [(0x51F9480, 0x51F9673)])

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], changed, rows, table)

    def test_map_halves_are_the_registered_callees(self):
        operands = self.report['records'][0]['operands']
        self.assertIn('0x521d7f0', [o.get('destination') for o in operands])
        self.assertIn('0x5834f80', [o.get('destination') for o in operands])

    def test_registry_row_uses_the_packet(self):
        # The row as this packet registered it, under any dependency relocation fill wave.
        rows = {w['start']: unfilled(w, DEPENDENCY_WAVES) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            self.assertEqual(row['source']['path'], str((PACKET/'bodies.bin').relative_to(ROOT)))
            self.assertEqual(row['source']['offset'], record['source_offset'])
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['dependency'], 'rust-core')


if __name__ == '__main__':
    unittest.main()
