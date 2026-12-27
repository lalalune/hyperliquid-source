'''Replay the map-promotion Vec::from_iter bodies, reject changed inputs and check their registry rows.'''
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-alloc-promotion-tree-rows'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location('promotion_tree_rows', PACKET/'build.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class PromotionTreeRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual((report, code), (self.report, self.code))

    def test_changed_code_table_and_destination_are_rejected(self):
        for record in self.report['records']:
            row = self.report['functions'][record['function']]
            self.assertTrue(0 <= row['source_offset']
                            and row['source_offset']+row['length'] <= len(self.code),
                            'source slice outside bodies.bin')
            code = self.code[row['source_offset']:row['source_offset']+row['length']]
            self.assertEqual(len(code), row['length'])
            links, table = row['relocations'], bytes.fromhex(row['exception_table'])
            for r in links:
                self.assertTrue(0 <= r['offset'] and r['offset']+4 <= len(code),
                                'relocation field outside body')
            fields = set(i for r in links for i in range(r['offset'], r['offset']+4))
            at = max(i for i in range(len(code)) if i not in fields)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.ring.compare(self.target, record['start'], code[:at]+bytes([code[at] ^ 1])+code[at+1:], links, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.ring.compare(self.target, record['start'], code, links, table[:-1]+b'~' if table else b'~')
            swapped = [dict(r, symbol='_rjem_sdallocx' if r['symbol'].endswith('malloc') else r['symbol']) for r in links]
            self.assertNotEqual(swapped, links)
            with self.assertRaises(ValueError):
                packet.ring.compare(self.target, record['start'], code, swapped, table)

    def test_registry_rows_use_the_packet(self):
        starts = {record['start'] for record in self.report['records']}
        self.assertEqual(len(starts), len(self.report['records']),
                         'duplicate record start')
        rows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] in starts]
        registered = as_registered(rows, PACKET.name)
        self.assertEqual(len({w['start'] for w in registered}), len(registered),
                         'duplicate registry start')
        rows = {w['start']: w for w in registered}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['dependency']), (record['end'], 'rust-alloc'))
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()
