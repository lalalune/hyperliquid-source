"""RE-002-node115-data-object-windows: the registered data windows are the committed compiled bytes, and equal #115."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-data-object-windows'
SHARD = ROOT / 'research/data-windows/node115-data-object-windows.json'
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-data-objects'))


def digest(data):
    return hashlib.sha256(data).hexdigest()


class DataObjectWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.data = (PACKET / 'sections.bin').read_bytes()
        cls.rows = json.loads(SHARD.read_text())['data_windows']
        cls.index = json.loads((ROOT / 'research/data-windows.json').read_text())

    def test_index_pins_the_evidence(self):
        rel = 'research/work-items/RE-002-node115-data-object-windows/'
        self.assertIn('research/data-windows/node115-data-object-windows.json', self.index['shards'])
        self.assertEqual(self.index['evidence_sha256'][rel + 'sections.bin'], digest(self.data))
        self.assertEqual(self.index['evidence_sha256'][rel + 'records.json'],
                         digest((PACKET / 'records.json').read_bytes()))

    def test_rows_match_records(self):
        doc, rows = self.doc, self.rows
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(len(rows), len(doc['records']))
        self.assertEqual(len(rows), doc['metrics']['sections'])
        self.assertEqual(len(self.data), doc['metrics']['bytes'])
        self.assertEqual(len({r['id'] for r in rows}), len(rows))
        offset, last = 0, 0
        for i, (row, rec) in enumerate(zip(rows, doc['records'])):
            self.assertTrue(row['id'].startswith('node115-dobjw-'))
            self.assertEqual((row['address'], row['size']), (rec['start'], rec['size']))
            self.assertEqual(rec['end'], rec['start'] + rec['size'])
            self.assertGreaterEqual(rec['start'], last)
            last = rec['end']
            self.assertEqual(rec['source_offset'], offset)
            body = self.data[offset:offset + rec['size']]
            offset += rec['size']
            self.assertEqual(digest(body), row['target_body_sha256'])
            self.assertEqual(digest(body), row['source']['body_sha256'])
            self.assertEqual(digest(body), rec['source_body_sha256'])
            self.assertEqual(row['source']['offset'], rec['source_offset'])
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['component'], rec['component'])
            self.assertEqual(row.get('dependency'), rec['dependency'])
            self.assertIn(row['section'], ('.data.rel.ro', '.data'))
            for s in rec['relocations']:
                self.assertEqual(body[s['offset']:s['offset'] + 8], bytes(8))
            self.assertLess(8 * len(rec['relocations']), rec['size'])
        self.assertEqual(offset, len(self.data))

    def test_bytes_and_slots_equal_the_node(self):
        import scan
        if not scan.NODE.is_file() or scan.NODE.stat().st_size < 1 << 20:
            self.skipTest('node #115 artifact not pulled')
        node = scan.Node()
        rel = node.relocations()
        for rec in self.doc['records']:
            a, n = rec['start'], rec['size']
            body = self.data[rec['source_offset']:rec['source_offset'] + n]
            self.assertEqual(node.read(a, n), body, hex(a))
            self.assertEqual({x - a for x in rel if a <= x < a + n}, {s['offset'] for s in rec['relocations']})
            for s in rec['relocations']:
                self.assertEqual(rel[a + s['offset']][0], 8)
                self.assertEqual(rel[a + s['offset']][2], s['addend'])

    def test_negative_control(self):
        """A one-byte change of a committed section no longer equals the node."""
        import scan
        if not scan.NODE.is_file() or scan.NODE.stat().st_size < 1 << 20:
            self.skipTest('node #115 artifact not pulled')
        rec = self.doc['records'][0]
        body = bytearray(self.data[rec['source_offset']:rec['source_offset'] + rec['size']])
        free = next(i for i in range(len(body)) if all(not s['offset'] <= i < s['offset'] + 8
                                                       for s in rec['relocations']))
        body[free] ^= 1
        self.assertNotEqual(scan.Node().read(rec['start'], rec['size']), bytes(body))


if __name__ == '__main__':
    unittest.main()
