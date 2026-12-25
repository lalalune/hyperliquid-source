"""Recheck the node #115 deque-or-map Result drop stride variants against the captured bytes."""
from hashlib import sha256
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from packet_files import as_registered

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-dequemap-variants'
WAVE = HERE.parent / 'RE-001-i3906-foundation-relocations-wave3'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class DequemapVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {}
        for w in as_registered(reg['windows'], WAVE.name):
            if WAVE.name not in w['evidence'].split('/'):
                w, = as_registered([w], HERE.name)
            cls.reg[w['id']] = w
        cls.pinned = reg['evidence_sha256']

    def rd(self, va, n):
        return self.elf[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]

    def dest(self, va, r):
        p = va + r['offset']
        v, = struct.unpack('<i', self.rd(p, 4))
        return p + v - r['addend']

    @staticmethod
    def free(r):
        return r['kind'] == 4 and r['symbol'] != '_Unwind_Resume'

    def src(self, b):
        return self.blob[b['offset']:b['offset'] + b['length']]

    def bound(self, va, body):
        return tuple(self.dest(va, r) for r in body['relocations'] if not self.free(r))

    def test_pins(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
        self.assertEqual(self.doc['target_sha256'], TARGET)
        self.assertFalse(self.doc['captured_binary_executed'])
        for name in ('windows.json', 'bodies.bin'):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies:
            self.assertEqual(sha256(self.src(b)).hexdigest(), b['body_sha256'])

    def test_registered_canonicals_reproduced(self):
        for wid in self.doc['registered_reproduced']:
            w = self.reg[wid]
            n = w['end'] - w['start']
            self.assertTrue(any(b['length'] == n and compare(self.src(b), self.rd(w['start'], n), b['relocations'])['relocation_qualified']
                                for b in self.bodies), wid)
        self.assertEqual(len(self.doc['registered_reproduced']), self.doc['summary']['registered_windows_reproduced'])

    def test_recompare_bindings_and_negative_control(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        by_symbol = {b['symbol']: b for b in self.bodies}
        path = str(HERE.relative_to(ROOT) / 'windows.json')
        total = 0
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component']), (r['start'], r['end'], 'foundation'))
            # Wave 3 retained the compiler object and its pointer as a prior candidate.
            original = w.get('prior_candidate', w)
            self.assertEqual(original['evidence'], path)
            self.assertEqual(original['relocations'], {'path': path, 'pointer': ['records', i, 'relocations']})
            for key in ('id', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(original[key], r[key])
                self.assertEqual(w[key], r[key])
            b = by_symbol[r['body']]
            self.assertEqual(original['source'], {
                'path': str(HERE.relative_to(ROOT) / 'bodies.bin'), 'encoding': 'binary',
                'offset': b['offset'], 'length': b['length'], 'body_sha256': b['body_sha256']})
            self.assertEqual((r['source_offset'], r['source_body_sha256']), (b['offset'], b['body_sha256']))
            fields = [{k: v for k, v in x.items() if k != 'symbol'} for x in b['relocations']]
            self.assertEqual(r['relocations'], fields)
            target = self.rd(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            res = compare(self.src(b), target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(self.src(b), bytes(bad), r['relocations'])['relocation_qualified'])
            c = self.reg[r['binding_window']]
            n = c['end'] - c['start']
            cb = [x for x in self.bodies if x['length'] == n and self.bound(c['start'], x) == self.bound(r['start'], b) and compare(self.src(x), self.rd(c['start'], n), x['relocations'])['relocation_qualified']]
            self.assertTrue(cb)
            self.assertEqual(self.bound(r['start'], b), self.bound(c['start'], cb[0]), r['id'])
            for rel, d in zip(r['relocations'], r['relocation_destinations'], strict=True):
                self.assertEqual(hex(self.dest(r['start'], rel)), d['va'])
            total += len(target)
        self.assertEqual(total, self.doc['summary']['bytes'])

    def test_wave3_placements(self):
        path = str(WAVE.relative_to(ROOT) / 'comparison.json')
        archive = str(WAVE.relative_to(ROOT) / 'placed.bin')
        data = (ROOT / path).read_bytes()
        placed = (ROOT / archive).read_bytes()
        specs = (WAVE / 'specs.json').read_bytes()
        self.assertEqual(sha256(data).hexdigest(), self.pinned[path])
        self.assertEqual(sha256(placed).hexdigest(), self.pinned[archive])
        self.assertEqual(sha256(specs).hexdigest(), '7d815e7cf13b2bdb8185ae5fcca64b1a39a6b73899bc089b3bfaafde2219d469')
        wave, plan = json.loads(data), json.loads(specs)
        self.assertEqual((wave['target_sha256'], plan['target_sha256']), (TARGET, TARGET))
        records = {r['id']: r for r in self.doc['records']}
        promoted = {wid for wid in records if 'prior_candidate' in self.reg[wid]}
        rows = {r['id']: (i, r) for i, r in enumerate(wave['records']) if r['id'] in records}
        cases = [(f, t) for f in plan['families'] for t in f['targets'] if t['id'] in records]
        self.assertEqual(set(rows), promoted)
        self.assertCountEqual([t['id'] for _, t in cases], promoted)
        witnesses = {(r['start'], r['end']): r['body'] for wid, r in records.items() if wid not in promoted}
        raw = 0
        for family, t in cases:
            wid = t['id']
            r, w = records[wid], self.reg[wid]
            i, row = rows[wid]
            n = r['end'] - r['start']
            for item in (row, t):
                self.assertEqual((item['start'], item['end'], item['length']), (r['start'], r['end'], n))
            self.assertEqual(row['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(row['baseline_raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            self.assertEqual(w['evidence'], path)
            off = row['source_offset']
            body = placed[off:off + n]
            self.assertEqual(w['source'], {'path': archive, 'encoding': 'binary', 'offset': off,
                                           'length': n, 'body_sha256': row['source_body_sha256']})
            self.assertEqual(sha256(body).hexdigest(), row['source_body_sha256'])
            remaining = row['relocations']
            self.assertEqual(remaining, t['surviving_relocations'])
            if remaining:
                self.assertEqual(w['relocations'], {'path': path, 'pointer': ['records', i, 'relocations']})
            else:
                self.assertNotIn('relocations', w)

            # Rebuild only from the original object and two unpromoted same-body witnesses.
            start = r['source_offset']
            rebuilt = bytearray(self.blob[start:start + n])
            self.assertEqual(sha256(rebuilt).hexdigest(), t['masked_source_sha256'])
            spans = {(s['start'], s['end']) for s in family['witness_spans']}
            self.assertEqual(len(spans), 2)
            for span in spans:
                self.assertEqual(witnesses[span], r['body'])
            slots = family['predicted_slots']
            self.assertCountEqual(remaining + [dict(x, width=4) for x in slots], r['relocations'])
            for slot in slots:
                destinations = {self.dest(va, slot) for va, _ in spans}
                self.assertEqual(len(destinations), 1)
                pos = slot['offset']
                struct.pack_into('<i', rebuilt, pos, destinations.pop() + slot['addend'] - r['start'] - pos)
            self.assertEqual(rebuilt, body, wid)
            target = self.rd(r['start'], n)
            result = compare(body, target, remaining)
            self.assertTrue(result['relocation_qualified'], wid)
            self.assertEqual(result['raw_equal'], not remaining)
            self.assertEqual(result['raw_equal_bytes'], row['raw_equal_bytes'])
            raw += result['raw_equal']
            for slot in slots:
                bad = bytearray(body)
                bad[slot['offset']] ^= 1
                self.assertFalse(compare(bad, target, remaining)['relocation_qualified'], wid)
        self.assertEqual((len(promoted), raw), (27, 17))

    @unittest.skipUnless((ROOT / 'work/index/node-115-fde.tsv').is_file(), 'make fde-index output not present')
    def test_complete_fdes_and_local_callees(self):
        with open(ROOT / 'work/index/node-115-fde.tsv') as fh:
            fde = {int(x['start_va'], 16): int(x['end_va'], 16) for x in csv.DictReader(fh, delimiter='\t')}
        for r in self.doc['records']:
            self.assertEqual(fde.get(r['start']), r['end'], r['id'])
            for d in r['relocation_destinations']:
                if not d['bound_to_registered']:
                    self.assertIn(int(d['va'], 16), fde)


if __name__ == '__main__':
    unittest.main()
