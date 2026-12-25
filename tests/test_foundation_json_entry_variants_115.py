"""Recheck the node #115 serde_json serialize_entry stride variants against the captured bytes."""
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

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-json-entry-variants'
WAVE = HERE.parent / 'RE-001-i3906-foundation-relocations-wave3'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class JsonEntryVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        cls.wave = json.loads((WAVE / 'comparison.json').read_bytes())
        cls.placed = (WAVE / 'placed.bin').read_bytes()
        specs = json.loads((WAVE / 'specs.json').read_bytes())
        cls.witnesses = {t['id']: f['witness_spans'] for f in specs['families'] for t in f['targets']
                         if t['shard'] == 'foundation-json-entry-variants.json'}
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in reg['windows']}
        cls.pinned = reg['evidence_sha256']

    def rd(self, va, n):
        return self.elf[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]

    def dest(self, va, r):
        p = va + r['offset']
        v, = struct.unpack('<i', self.rd(p, 4))
        return p + v - r['addend']

    def src(self, b):
        return self.blob[b['offset']:b['offset'] + b['length']]

    def bound(self, va, body):
        return tuple(self.dest(va, r) for r in body['relocations'] if 'collect' not in r['symbol'])

    def test_pins(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
        self.assertFalse(self.doc['captured_binary_executed'])
        self.assertEqual(self.doc['target_sha256'], TARGET)
        self.assertEqual(self.wave['target_sha256'], TARGET)
        for path in (HERE / 'windows.json', HERE / 'bodies.bin', WAVE / 'comparison.json', WAVE / 'placed.bin'):
            self.assertEqual(self.pinned[str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())
        for b in self.bodies:
            self.assertEqual(sha256(self.src(b)).hexdigest(), b['body_sha256'])

    def test_registered_canonicals_reproduced(self):
        for wid in self.doc['registered_reproduced']:
            w = self.reg[wid]
            n = w['end'] - w['start']
            self.assertTrue(any(b['length'] == n and compare(self.src(b), self.rd(w['start'], n), b['relocations'])['relocation_qualified']
                                for b in self.bodies), wid)
        self.assertEqual(len(self.doc['registered_reproduced']), self.doc['summary']['registered_windows_reproduced'])

    def check_candidate(self, w, i, r, evidence, binary):
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            self.assertEqual(w[key], r[key])
        self.assertEqual((w['target'], w['component']), ('node115', 'foundation'))
        path = str(evidence.relative_to(ROOT))
        self.assertEqual(w['evidence'], path)
        self.assertEqual(w['relocations'], {'path': path, 'pointer': ['records', i, 'relocations']})
        self.assertEqual(w['source'], {
            'path': str(binary.relative_to(ROOT)), 'encoding': 'binary',
            'offset': r['source_offset'], 'length': r['end'] - r['start'],
            'body_sha256': r['source_body_sha256']})

    def check_placement(self, w, i, placed, r, source, target):
        self.check_candidate(w, i, placed, WAVE / 'comparison.json', WAVE / 'placed.bin')
        off = placed['source_offset']
        active = self.placed[off:off + len(target)]
        self.assertEqual(sha256(active).hexdigest(), placed['source_body_sha256'])
        # Only fields removed from the original mask may change in the placed object.
        remaining = placed['relocations']
        self.assertEqual(remaining, [rel for rel in r['relocations'] if rel in remaining])
        self.assertEqual(placed['surviving_reloc_count'], len(remaining))
        self.assertEqual(placed['placed_reloc_count'], len(r['relocations']) - len(remaining))
        restored = bytearray(active)
        for rel, dest in zip(r['relocations'], r['relocation_destinations'], strict=True):
            if rel not in remaining:
                self.assertTrue(dest['bound_to_canonical'])
                p = rel['offset']
                disp, = struct.unpack_from('<i', active, p)
                va = r['start'] + p + disp - rel['addend']
                self.assertEqual(va, int(dest['va'], 16))
                self.assertEqual({self.dest(v['start'], rel) for v in self.witnesses[r['id']]}, {va})
                restored[p:p + 4] = source[p:p + 4]
        self.assertEqual(bytes(restored), source)
        result = compare(active, target, remaining)
        self.assertTrue(result['relocation_qualified'], r['id'])
        self.assertEqual(result['raw_equal_bytes'], placed['raw_equal_bytes'])
        self.assertEqual(placed['baseline_raw_equal_bytes'], r['comparison']['raw_equal_bytes'])

    def test_recompare_bindings_and_negative_control(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        self.assertEqual(len(self.doc['records']), 184)
        by_symbol = {(b['symbol'], b['mode']): b for b in self.bodies}
        upgrades = {x['id']: (i, x) for i, x in enumerate(self.wave['records'])
                    if x['shard'] == 'foundation-json-entry-variants.json'}
        self.assertEqual(len(upgrades), 74)
        self.assertEqual(upgrades.keys(), self.witnesses.keys())
        starts = {r['start'] for _, r in upgrades.values()}
        self.assertTrue(starts.isdisjoint(v['start'] for spans in self.witnesses.values() for v in spans))
        total = 0
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component']), (r['start'], r['end'], 'foundation'))
            original = w
            while isinstance(original, dict) and original.get('evidence') != str((HERE / 'windows.json').relative_to(ROOT)) and 'prior_candidate' in original:
                original = original['prior_candidate']
            self.check_candidate(original, i, r, HERE / 'windows.json', HERE / 'bodies.bin')
            b = by_symbol[(r['body'], r['mode'])]
            self.assertEqual((b['offset'], b['body_sha256'], b['stride']),
                             (r['source_offset'], r['source_body_sha256'], r['stride']))
            self.assertEqual(len(b['relocations']), 6)
            self.assertEqual(sum('collect' in rel['symbol'] for rel in b['relocations']), 1)
            target = self.rd(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            res = compare(self.src(b), target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(self.src(b), bytes(bad), r['relocations'])['relocation_qualified'])
            c = self.reg[r['binding_canonical']]
            n = c['end'] - c['start']
            cb = [x for x in self.bodies if x['length'] == n and compare(self.src(x), self.rd(c['start'], n), x['relocations'])['relocation_qualified']]
            self.assertTrue(cb)
            self.assertEqual(self.bound(r['start'], b), self.bound(c['start'], cb[0]), r['id'])
            for obj, rel, d in zip(b['relocations'], r['relocations'], r['relocation_destinations'], strict=True):
                self.assertEqual(obj, dict(rel, symbol=d['symbol']))
                self.assertEqual(d['offset'], rel['offset'])
                self.assertEqual(d['bound_to_canonical'], 'collect' not in obj['symbol'])
                self.assertEqual(hex(self.dest(r['start'], rel)), d['va'])
            if r['id'] in upgrades:
                index, placed = upgrades.pop(r['id'])
                wave_row = w
                while isinstance(wave_row, dict) and wave_row.get('evidence') != str((WAVE / 'comparison.json').relative_to(ROOT)) and 'prior_candidate' in wave_row:
                    wave_row = wave_row['prior_candidate']
                self.check_placement(wave_row, index, placed, r, self.src(b), target)
            total += len(target)
        self.assertFalse(upgrades)
        self.assertEqual(total, self.doc['summary']['bytes'])

    @unittest.skipUnless((ROOT / 'work/index/node-115-fde.tsv').is_file(), 'make fde-index output not present')
    def test_complete_fdes_and_collect_callees(self):
        with open(ROOT / 'work/index/node-115-fde.tsv') as fh:
            fde = {int(x['start_va'], 16): int(x['end_va'], 16) for x in csv.DictReader(fh, delimiter='\t')
                   if x['section'] == '.text'}
        for r in self.doc['records']:
            self.assertEqual(fde.get(r['start']), r['end'], r['id'])
            for d in r['relocation_destinations']:
                if not d['bound_to_canonical']:
                    self.assertIn(int(d['va'], 16), fde)


if __name__ == '__main__':
    unittest.main()
