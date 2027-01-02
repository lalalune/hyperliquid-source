import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / 'research/work-items/RE-001-node115-alt-hhq-vec-visitors-58ca280'
sys.path.insert(0, str(REPO / 'tools'))
import byte_progress
import elf_index

IDS = {0x58CA280: 'node115-dep-alt-hhq-vec-visitor-58ca280', 0x58CD140: 'node115-dep-alt-hhq-vec-visitor-58cd140'}


class AltHhqVecVisitors115(unittest.TestCase):
    def test_partial_bodies_and_registry(self):
        node = (REPO / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        text = [s for s in elf_index.sections(node) if s['name'] == '.text'][0]
        data = json.loads((PACKET / 'compiled.json').read_text(encoding='utf-8'))
        blob = (PACKET / 'bodies.bin').read_bytes()
        windows = byte_progress.load_registry(REPO)['windows']
        self.assertEqual([(r['start'], r['end'] - r['start']) for r in data['records']],
                         [(0x58CA280, 826), (0x58CD140, 826)])
        for rec in data['records']:
            off = text['offset'] + rec['start'] - text['address']
            native = node[off:rec['end'] - rec['start'] + off]
            body = blob[rec['source_offset']:rec['source_offset'] + rec['source_length']]
            self.assertEqual(hashlib.sha256(native).hexdigest(), rec['target_body_sha256'])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec['source_body_sha256'])
            result = byte_progress.compare(body, native, rec['relocations'])
            self.assertFalse(result['relocation_qualified'])
            self.assertEqual(result['equal_non_relocation_bytes'], rec['comparison']['equal_non_relocation_bytes'])
            self.assertGreater(result['equal_non_relocation_bytes'], 0)
            hits = [w['id'] for w in windows if w['start'] < rec['end'] and w['end'] > rec['start']]
            self.assertEqual(hits, [IDS[rec['start']]])


if __name__ == '__main__':
    unittest.main()
