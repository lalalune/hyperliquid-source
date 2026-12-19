"""RE-002. Reapply collection relocations to compiler bytes and compare full #115 FDEs."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from elf_index import sections
from fde_extents import fde_extents

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKETS = {
    'collections-iterator': 225, 'collections-vec': 214, 'collections-clone': 85,
    'collections-edit': 100, 'collections-balance': 20, 'residual-collect': 88,
    'residual-sort': 181, 'residual-builders': 93, 'residual-containers': 152,
    'residual-folds': 94,
}
# Later recorded dependency retags (defining crate of the recorded symbol); extents and bytes are unchanged.
RETAGS = 'research/work-items/RE-002-node115-alloc-owner-corrections-6/owners.json'


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CollectionPlacements115(unittest.TestCase):
    def test_relink_and_compare_all_bytes(self):
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(digest(image), TARGET)
        text, = [s for s in sections(image) if s['name'] == '.text']
        bias = text['offset'] - text['address']
        frames = {f['start']: f['end'] for f in fde_extents(image)[1] if f['section'] == '.text'}
        db = load_registry(ROOT)
        registered = {w['id']: w for w in db['windows'] if w['target'] == 'node115'}
        retags = {c['id']: c for c in json.loads((ROOT / RETAGS).read_bytes())['corrections']}
        retagged = set()
        seen = set()
        total = fields = selected = 0
        for suffix, count in PACKETS.items():
            folder = Path('research/work-items/RE-002-node115-hashbrown-' + suffix + '-link')
            report = folder / 'linked-comparison.json'
            rows = json.loads((ROOT / report).read_bytes())['records']
            self.assertEqual(len(rows), count)
            raw = (ROOT / folder / 'compiler-code.bin').read_bytes()
            linked = (ROOT / folder / 'linked-code.bin').read_bytes()
            # Some producers emit compiler members by ID before ordering the linked bodies.
            if suffix in ('collections-balance', 'residual-sort', 'residual-builders',
                          'residual-containers', 'residual-folds'):
                rows.sort(key=lambda r: r['id'])
            cursor = 0
            for r in rows:
                w = registered[r['id']]
                if w['id'] == 'node115-rsc-2486360':
                    # RE-012 independently placed this same VecDeque function.
                    peer = 'research/work-items/RE-012-node115-peer-response-queue/append-link/'
                    self.assertEqual(w['evidence'], peer + 'offline.log')
                    self.assertEqual(w['source']['path'], peer + 'linked.hex')
                    other = bytes.fromhex((ROOT / w['source']['path']).read_text())
                    self.assertEqual(other, linked[r['offset']:r['offset']+r['length']])
                else:
                    self.assertEqual(w['evidence'], str(report))
                if r['id'] in retags:
                    c = retags[r['id']]
                    self.assertEqual((c['start'], c['end']), (hex(w['start']), hex(w['end'])))
                    self.assertEqual((r['dependency'], w['dependency']), (c['from'], c['to']))
                    retagged.add(r['id'])
                else:
                    self.assertEqual(w['dependency'], r['dependency'])
                start, n = w['start'], r['length']
                self.assertNotIn(start, seen)
                seen.add(start)
                self.assertEqual((w['end'], frames[start]), (start + n, start + n))
                body = bytearray(raw[cursor:cursor+n])
                cursor += n
                self.assertEqual(digest(body), r['unlinked_sha256'])
                self.assertTrue(w['prior_candidate']['relocations'])
                self.assertIsNone(w['relocations'])
                occupied = set()
                for f in r['fields']:
                    off = f['offset']
                    self.assertTrue(0 <= off <= n - 4)
                    self.assertTrue(occupied.isdisjoint(range(off, off+4)))
                    occupied.update(range(off, off+4))
                    self.assertIn(f['kind'], (2, 4, 9))
                    self.assertEqual(body[off:off+4], bytes(4))
                    struct.pack_into('<i', body, off, f['destination'] + f['addend'] - start - off)
                    fields += 1
                self.assertEqual(body, image[start+bias:start+bias+n])
                self.assertEqual(body, linked[r['offset']:r['offset']+n])
                self.assertEqual(digest(body), w['source']['body_sha256'])
                self.assertGreater(r['control_mismatches'], 0)
                selected += any(f['basis'] == 'whole-body trial' for f in r['fields'])
                total += n
            self.assertEqual((cursor, cursor), (len(raw), len(linked)))
        self.assertEqual((len(seen), total, fields, selected), (1252, 976374, 12891, 1167))
        self.assertEqual(retagged, {'node115-coll-w12-5ca8b10'})
        wave12 = [w for k, w in registered.items() if k.startswith('node115-coll-w12-')]
        self.assertEqual((len(wave12), sum(w['end'] - w['start'] for w in wave12)), (3536, 2625379))
        # Some original census entries still point to their relocation lists.
        # Compare all their bytes independently of whether that metadata remains.
        archives = {}
        for w in wave12:
            source = w['source']
            self.assertEqual(source['encoding'], 'binary')
            path = source['path']
            if path not in archives:
                archives[path] = (ROOT / path).read_bytes()
                self.assertEqual(digest(archives[path]), db['evidence_sha256'][path])
            offset = source.get('offset', 0)
            n = source.get('length', w['end'] - w['start'])
            actual = archives[path][offset:offset+n]
            self.assertEqual(n, w['end'] - w['start'])
            self.assertEqual(actual, image[w['start']+bias:w['end']+bias], w['id'])
            self.assertEqual(digest(actual), source['body_sha256'])
            self.assertEqual(source['body_sha256'], w['target_body_sha256'])


if __name__ == '__main__':
    unittest.main()
