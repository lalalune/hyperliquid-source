"""Check the rebuilt L1Map removal for wide rows and the registry rows that use it (#3906)."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-foundation-l1map-remove-nested'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('l1map_remove_nested', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class L1MapRemoveWideRows(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=2, windows=2, bytes=751, relocation_fields=8))
        self.assertEqual(sorted(r['start'] for r in report['records']), [0x243dd70, 0x4dde7e0])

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

    def test_wide_rows_do_not_demote(self):
        """The removal floor is half the entry limit, which is 0 for rows of 272 bytes and more."""
        text = (PACKET/'src/l1_map.rs').read_text()
        body = text[text.index('pub fn remove(&mut self, key: &K)'):]
        body = body[:body.index('    pub fn entry(')]
        self.assertIn('self.demote_if_small(Self::ENTRY_LIMIT / 2);', body)
        self.assertNotIn('MIN_TREE_LEN', body)
        record = next(r for r in self.report['records'] if r['start'] == 0x4dde7e0)
        symbols = {r['symbol'] for r in self.report['functions'][record['function']]['relocations']}
        self.assertFalse(any('from_iter' in s or 'IntoIter' in s for s in symbols), symbols)

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            while isinstance(row.get('prior_candidate'), dict) and PACKET.name not in str(row.get('evidence', '')):
                row = row['prior_candidate']
            self.assertEqual(row['source']['path'], str(PACKET.relative_to(ROOT))+'/bodies.bin')
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['source']['offset'], record['source_offset'])
        self.assertEqual(rows[0x243dd70]['dependency'], 'rust-alloc')
        self.assertEqual(rows[0x4dde7e0]['component'], 'foundation')


if __name__ == '__main__':
    unittest.main()
