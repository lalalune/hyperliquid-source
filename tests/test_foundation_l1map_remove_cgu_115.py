"""Check the rebuilt L1Map::remove for nested-map values (codegen-units = 3) and its registry rows (#3906)."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-foundation-l1map-remove-cgu'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_remove_cgu', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapRemoveNestedCgu3(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=1, windows=3, bytes=1737, relocation_fields=24))
        self.assertEqual(sorted(r['start'] for r in report['records']), [0x4dddf70, 0x4ddf7e0, 0x4ddfdc0])

    def test_one_changed_byte_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            packet.compare(self.target, record['start'], code, rows, table)
            for at in (min(i for i in range(len(code)) if i not in masked),
                       max(i for i in range(len(code)) if i not in masked)):
                changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
                with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                    packet.compare(self.target, record['start'], changed, rows, table)

    def test_padded_source_is_generated(self):
        spec = importlib.util.spec_from_file_location('l1map_remove_cgu_pad', PACKET/'pad.py')
        pad = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pad)
        self.assertEqual((PACKET/'src/l1_map_padded.rs').read_text(), pad.padded())
        self.assertIn('codegen-units = 3', (PACKET/'Cargo.toml').read_text())

    def test_tree_removal_stays_a_call(self):
        symbols = {r['symbol'] for r in self.report['functions'][0]['relocations']}
        self.assertTrue(any('8BTreeMap' in s and 'remove' in s for s in symbols), symbols)
        self.assertTrue(any('binary_search_by' in s for s in symbols), symbols)

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            orig = row
            while isinstance(orig.get('prior_candidate'), dict) and PACKET.name not in str(orig.get('evidence', '')):
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['path'], str(PACKET.relative_to(ROOT))+'/bodies.bin')
            self.assertEqual(orig['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(orig['source']['offset'], record['source_offset'])
            self.assertEqual(row['component'], 'foundation')


if __name__ == '__main__':
    unittest.main()
