import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / 'research/work-items/RE-006-node115-orderbook-p03-twap-validate-57caa40'
sys.path.insert(0, str(REPO / 'tools'))
import byte_progress
import elf_index

IDS = {a: 'node115-fp-orderbook-p03-twap-validate-%x' % a for a in (0x57CAA40, 0x57CA550, 0x22E5C90, 0x57CAF30)}


class OrderbookTwapValidate115(unittest.TestCase):
    def test_bodies_and_registry(self):
        node = (REPO / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        text = [s for s in elf_index.sections(node) if s['name'] == '.text'][0]
        data = json.loads((PACKET / 'compiled.json').read_text())
        blob = (PACKET / 'bodies.bin').read_bytes()
        windows = byte_progress.load_registry(REPO)['windows']
        self.assertEqual([(r['start'], r['end'] - r['start']) for r in data['records']],
                         [(0x57CAA40, 1258), (0x57CA550, 1258), (0x22E5C90, 1258), (0x57CAF30, 1518)])
        for rec in data['records']:
            off = text['offset'] + rec['start'] - text['address']
            native = node[off:rec['end'] - rec['start'] + off]
            body = blob[rec['source_offset']:rec['source_offset'] + rec['source_length']]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec['target_body_sha256'])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec['source_body_sha256'])
            result = byte_progress.compare(body, native, rec['relocations'])
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual(result['equal_non_relocation_bytes'], rec['comparison']['equal_non_relocation_bytes'])
            self.assertEqual(result['equal_non_relocation_bytes'], result['non_relocation_bytes'])
            hits = [w['id'] for w in windows if w['start'] < rec['end'] and w['end'] > rec['start']]
            self.assertEqual(hits, [IDS[rec['start']]])
        self.assertEqual([sorted(c['body_bytes'].values()) for c in data['controls']], [[1258, 1258, 1518], [1258, 1258, 1518], [1262, 1262, 1522], [1255, 1255, 1515], [1258, 1258, 1515], [1258, 1258, 1514], [1258, 1258, 1527]])


if __name__ == '__main__':
    unittest.main()
