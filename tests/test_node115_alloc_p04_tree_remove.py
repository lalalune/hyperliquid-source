"""Check the alloc-p04 BTreeMap::remove rebuilds (six codegen units) and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-alloc-p04-tree-remove'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402
spec = importlib.util.spec_from_file_location('alloc_p04_tree_remove', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
ops = packet.ops


class AllocP04TreeRemove(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = ops.insert.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = ops.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(functions=4, windows=5, bytes=2591, relocation_fields=50))

    def test_one_changed_byte_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            ops.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                ops.compare(self.target, record['start'], changed, rows, table)

    def test_both_copies_use_one_function(self):
        names = {r['start']: self.report['functions'][r['function']]['symbol'] for r in self.report['records']}
        self.assertEqual(set(names), {0x51d5130, 0x51d58b0, 0x51d5d20, 0x51d6870, 0x51d9e00})
        self.assertEqual(names[0x51d5130], names[0x51d5d20])
        self.assertIn('8BTreeMapy', names[0x51d5130])
        self.assertTrue(names[0x51d5130].split('E6remove')[0].endswith('tbEEAyj8_E'))

    def test_168_byte_value_row_has_its_own_function(self):
        names = {r['start']: self.report['functions'][r['function']]['symbol'] for r in self.report['records']}
        self.assertNotEqual(names[0x51d6870], names[0x51d5130])
        self.assertIn('8BTreeMapy', names[0x51d6870])
        self.assertIn('E6remove', names[0x51d6870])
        self.assertIn('OutOfLine', names[0x51d6870])

    def test_unit_key_row_has_its_own_function(self):
        names = {r['start']: self.report['functions'][r['function']]['symbol'] for r in self.report['records']}
        self.assertEqual(len({names[0x51d5130], names[0x51d58b0], names[0x51d6870]}), 3)
        self.assertIn('8BTreeMapu', names[0x51d58b0])
        self.assertIn('E6remove', names[0x51d58b0])
        self.assertIn('Tag', names[0x51d58b0])

    def test_pop_first_row(self):
        rows = {r['start']: self.report['functions'][r['function']] for r in self.report['records']}
        self.assertEqual(rows[0x51d9e00]['kind'], 'pop_first')
        self.assertIn('14tree_pop_first', rows[0x51d9e00]['symbol'])
        self.assertEqual(rows[0x51d9e00]['length'], 489)

    def test_profile_uses_six_codegen_units(self):
        self.assertIn('codegen-units = 6', (PACKET/'Cargo.toml').read_text())

    def test_registry_rows_use_the_packet(self):
        # The row as this packet registered it; a rust-alloc relocation wave may have filled its fields since.
        rows = {w['start']: unfilled(w, DEPENDENCY_WAVES) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['dependency']), (record['end'], 'rust-alloc'))
            self.assertEqual(row['source']['path'], str(PACKET.relative_to(ROOT)/'bodies.bin'))
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()
