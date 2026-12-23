"""RE-005 / RE-010 #3912. Separate eight unlinked signer bodies from historical placements."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import action_wire_signing_digest_115 as model
from byte_progress import compare, digest

PACKETS = ROOT/'research/work-items'
ENTRY = PACKETS/'RE-010-node115-action-signer-entry'
FIRST = PACKETS/'RE-010-i3912-action-wire-remaining-relocations'
WAVE = PACKETS/'RE-010-i3912-action-wire-relocations-wave1'
WITHDRAWN = PACKETS/'RE-005-node115-wire-low-wave1-withdrawal'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def rows(path):
    doc = json.loads(path.read_bytes())
    if doc['target_sha256'] != SHA:
        raise ValueError('target digest')
    return doc['records']


class SignerEntries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = model.load_image(ROOT/'artifacts/node/115/hl-node', SHA)
        cls.archive = bytes.fromhex((ENTRY/'rebuilt.hex').read_text())
        cls.records = {r['start']: (i, r) for i, r in enumerate(rows(ENTRY/'records.json'))
                       if r['dependency'] is None}

    def at(self, address, size):
        off = self.image.offset(address)
        return self.image.blob[off:off+size]

    def body(self, record):
        start, end = record['start'], record['end']
        self.assertEqual(self.image.exact_fde(start), (start, end))
        off = record['source_offset']
        raw = self.archive[off:off+end-start]
        target = self.at(start, end-start)
        self.assertEqual(digest(raw), record['source_body_sha256'])
        self.assertEqual(digest(target), record['target_body_sha256'])
        return raw, target

    def test_unlinked_signer_registry(self):
        registry = json.loads((ROOT/'research/byte-windows/fp-action-wire.json').read_bytes())
        records = str((ENTRY/'records.json').relative_to(ROOT))
        bodies = str((ENTRY/'rebuilt.hex').relative_to(ROOT))
        self.assertEqual(set(self.records), {0x14cef90, 0x36aadf0, 0x3bca050, 0x3d38530,
                                            0x41c5490, 0x421bb70, 0x46e1cb0, 0x46e2460})
        for start, (index, r) in self.records.items():
            live, = [w for w in registry['windows'] if w['start'] == start]
            self.assertEqual(live['id'], f'node115-fp-action-wire-entry-{start:x}')
            self.assertEqual((live['component'], live['target'], live['evidence']),
                             ('action-wire', 'node115', records))
            self.assertEqual(live['end'], r['end'])
            self.assertEqual(live['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(live['source'], dict(path=bodies, encoding='hex', offset=r['source_offset'],
                                                  body_sha256=r['source_body_sha256']))
            self.assertEqual(live['relocations'], dict(path=records, pointer=['records', index, 'relocations']))
            raw, target = self.body(r)
            fields = r['relocations']
            self.assertEqual(compare(raw, target, fields), r['comparison'])
            self.assertTrue(r['comparison']['relocation_qualified'])
            self.assertFalse(r['comparison']['raw_equal'])
            changed = bytes([raw[0] ^ 1]) + raw[1:]
            self.assertFalse(compare(changed, target, fields)['relocation_qualified'])
            if r['lsda'] is not None:
                lsda = bytes.fromhex(r['lsda_hex'])
                self.assertEqual(self.at(r['lsda'], len(lsda)), lsda)

    def test_relocation_destinations_and_complete_callees(self):
        external = model.glob_dat_names(self.image)
        kinds, edges = Counter(), set()
        for start, (_, r) in self.records.items():
            raw, target = self.body(r)
            for f in r['relocations']:
                pos, kind = f['offset'], f['kind']
                kinds[kind] += 1
                self.assertEqual(raw[pos:pos+4], bytes(4))
                self.assertEqual(f['addend'], -4)
                dest = start + pos + 4 + struct.unpack_from('<i', target, pos)[0]
                self.assertEqual(f['destination'], dest)
                if 'callee' in f:
                    call = f['callee']
                    addr = self.image.relative()[dest] if kind == 9 else dest
                    self.assertEqual(self.image.exact_fde(addr), (call['start'], call['end']))
                    self.assertEqual(digest(self.at(addr, call['end']-addr)), call['sha256'])
                    edges.add(addr)
                elif 'data' in f:
                    self.assertEqual(kind, 2)
                elif f['symbol'] == 'memcpy':
                    self.assertEqual((kind, external[dest]), (9, 'memcpy'))
                else:
                    self.assertEqual((kind, f['symbol'], dest), (4, '_Unwind_Resume', 0x63f0a50))
                    self.assertEqual(self.at(dest, 2), b'\xff\x25')
                    self.assertEqual(dest+6+struct.unpack('<i', self.at(dest+2, 4))[0], f['slot'])
        self.assertEqual(kinds, {2: 34, 4: 46, 9: 62})
        self.assertEqual(len(edges), 35)

    def test_placed_operands_are_diagnostics_only(self):
        first = {r['start']: r for r in rows(FIRST/'comparison.json')}
        wave = {r['start']: r for r in rows(WAVE/'comparison.json')}
        withdrawn = {r['start']: r for r in rows(WITHDRAWN/'records.json')}
        before, after = (p.joinpath('placed.bin').read_bytes() for p in (FIRST, WAVE))
        counts, zero_bytes = {}, set()
        for start, (_, r) in self.records.items():
            raw, target = self.body(r)
            available = {f['offset']: f for f in r['relocations']}
            stages = []
            if start in first:
                old = first[start]
                self.assertEqual(old['prior_source_body_sha256'], digest(raw))
                stages.append((old, old['placed_fields'], before))
            if start in wave:
                stages.append((wave[start], withdrawn[start]['placed_fields'], after))
            counts[start] = [len(fields) for _, fields, _ in stages]
            previous = raw
            for old, fields, archive in stages:
                off = old['source_offset']
                placed = archive[off:off+len(raw)]
                self.assertEqual(digest(placed), old['source_body_sha256'])
                self.assertEqual(digest(target), old['target_body_sha256'])
                changed = set()
                for f in fields:
                    pos = f['offset']
                    original = available.pop(pos)
                    self.assertEqual((f['kind'], f['addend'], f['width']), (original['kind'], -4, 4))
                    self.assertEqual(placed[pos:pos+4], target[pos:pos+4])
                    self.assertEqual(previous[pos:pos+4], bytes(4))
                    for i in range(pos, pos+4):
                        if target[i]:
                            changed.add(i)
                        else:
                            zero_bytes.add((start, i))
                self.assertEqual({i for i, pair in enumerate(zip(previous, placed)) if pair[0] != pair[1]},
                                 changed)
                self.assertNotEqual(raw, placed)
                previous = placed
        self.assertEqual(zero_bytes, {(0x41c5490, 566), (0x41c5490, 743)})
        self.assertEqual(counts, {0x14cef90: [12, 1], 0x36aadf0: [3], 0x3bca050: [8], 0x3d38530: [],
                                  0x41c5490: [2, 2], 0x421bb70: [10], 0x46e1cb0: [17], 0x46e2460: [5]})
