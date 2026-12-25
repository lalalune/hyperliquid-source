"""Check the eight timed bucket comparisons against node #115 and the old compiler bytes."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
from bole_rate115 import load_image
from byte_progress import compare, load_registry
from replaced_rows import placed_rows

HERE = ROOT / 'research/work-items/RE-001-node115-bucket-references'
OLD = HERE.parent / 'RE-001-node115-foundation-bucket-run'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sig(data):
    return sha256(data).hexdigest()


def dest(raw, start, p):
    return start + p + 4 + int.from_bytes(raw[p:p+4], 'little', signed=True)


class BucketReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()
        cls.report = json.loads((HERE / 'comparison.json').read_bytes())
        cls.records = cls.report['records']
        cls.groups = cls.report['groups']
        cls.code = (HERE / 'placed.bin').read_bytes()
        cls.original = bytes.fromhex((OLD / 'rebuilt.hex').read_text())
        cls.prior = {r['start']: r for r in json.loads((OLD / 'records.json').read_bytes())['records']}
        if sig(cls.image.blob) != TARGET or cls.report['target_sha256'] != TARGET:
            raise AssertionError('expected node #115')

    def read(self, start, n):
        p = self.image.offset(start)
        return bytes(self.image.blob[p:p+n])

    def test_operands_reverse_to_original_compiler_output(self):
        expected = json.loads((HERE / 'previous.json').read_bytes())
        current = load_registry(ROOT)
        for name in ('comparison.json', 'previous.json', 'placed.bin'):
            p = HERE / name
            self.assertEqual(sig(p.read_bytes()), current['evidence_sha256'][str(p.relative_to(ROOT))])
        ids = {r['id'] for r in self.records}
        rows = [r for r in current['windows'] if r['id'] in ids]
        indexed = {r['id']: r for r in placed_rows(ROOT, rows, HERE.name)}
        counts = Counter()
        full = set()
        for i, (r, w) in enumerate(zip(self.records, expected, strict=True)):
            a, b = r['start'], r['end']
            self.assertEqual(self.image.exact_fde(a), (a, b))
            row = indexed[r['id']]
            self.assertEqual(row['prior_candidate']['pointer'], [i])
            self.assertEqual(row['placement']['pointer'], ['records', i])
            for key in ('id', 'component', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(row[key], w[key])
            self.assertEqual(row['component'], 'foundation')
            prior = self.prior[a]
            n, o, u = b - a, r['source_offset'], prior['source_offset']
            raw, placed = self.read(a, n), self.code[o:o+n]
            self.assertEqual(sig(raw), w['target_body_sha256'])
            self.assertEqual(sig(placed), row['source']['body_sha256'])
            self.assertEqual(compare(placed, raw, r['relocations']), r['comparison'])
            if not r['relocations']:
                full.add(a)
                self.assertEqual(placed, raw)
                self.assertNotIn('relocations', row)
            else:
                self.assertEqual(len(r['relocations']), 1)
                self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            restored = bytearray(placed)
            for f, prev in zip(r['plan'], prior['relocations'], strict=True):
                p = f['offset']
                self.assertEqual((p, f['kind'], -4), (prev['offset'], prev['kind'], prev['addend']))
                self.assertEqual(dest(raw, a, p), f['observed'])
                if f['role'] == 'work':
                    self.assertEqual(r['relocations'], [prev])
                    self.assertNotIn('predicted', f)
                    self.assertEqual(placed[p:p+4], bytes(4))
                    self.assertEqual(raw[p-1], 0xe8)
                    self.assertIn(f['observed'], self.image.fde_ends)
                    counts['open'] += 1
                    continue
                counts[f['kind']] += 1
                self.assertEqual(dest(placed, a, p), f['predicted'])
                self.assertEqual(f['observed'], f['predicted'])
                bad = bytearray(placed)
                struct.pack_into('<i', bad, p, dest(raw, a, p) + 8 - (a+p+4))
                check = compare(bad, raw, r['relocations'])
                self.assertFalse(check['relocation_qualified'])
                self.assertEqual(check['non_relocation_difference_offsets'], f['shift_diffs'])
                restored[p:p+4] = bytes(4)
            self.assertEqual(restored, self.original[u:u+n])
            self.assertEqual(sig(restored), w['source']['body_sha256'])
            self.assertEqual(compare(restored, raw, prior['relocations']), prior['comparison'])
            bad = bytearray(placed)
            bad[0] ^= 1
            self.assertFalse(compare(bad, raw, r['relocations'])['relocation_qualified'])
        self.assertEqual(full, {0x422cff0, 0x4780430})
        self.assertEqual(counts, {2: 64, 4: 40, 9: 144, 'open': 6})
        self.assertEqual(len(self.code), 8392)
        self.assertEqual(sum(r['comparison']['raw_equal_bytes'] for r in self.records), 8371)
        self.assertEqual(sum(self.prior[r['start']]['comparison']['raw_equal_bytes'] for r in self.records), 7484)

    def test_other_regions_agree_without_reading_the_held_out_group(self):
        for i, group in enumerate(self.report['peers']):
            addresses = [w['start'] for w in self.records if w['region'] != i]
            self.assertEqual(group['witnesses'], addresses)
            self.assertGreaterEqual(len(addresses), 4)
            for a in addresses:
                # Decode witnesses from the original relocation positions.
                w, = (r for r in self.records if r['start'] == a)
                raw = self.read(a, w['end'] - a)
                seen = set()
                for f, p in zip(w['plan'], self.prior[a]['relocations'], strict=True):
                    key = f['role']
                    if key in group['bindings']:
                        seen.add(key)
                        self.assertEqual(dest(raw, a, p['offset']), group['bindings'][key])
                self.assertEqual(seen, set(group['bindings']))
                self.assertEqual(len(seen), 18)
            for w in self.records:
                if w['region'] == i:
                    for f in w['plan']:
                        if f['role'] != 'work':
                            source = {**group['bindings'], **self.groups[i]}
                            self.assertEqual(f['predicted'], source[f['role']])

    def test_data_selection_and_every_rejected_assignment(self):
        rel, candidates = self.image.relative(), self.report['candidates']
        self.assertEqual([len(candidates[k]) for k in ('once', 'tables', 'sites')], [41, 5, 4])
        self.assertEqual([g['lookup'] for g in self.groups], [0x26d4660, 0x3704070, 0x4770930, 0x51eaff0])
        for g in self.groups:
            t = g['table']
            self.assertEqual(struct.unpack('<3Q', self.read(t, 24)), (0, 8, 8))
            self.assertEqual((rel[t+24], rel[t+32]), (g['shim'], g['callback']))
            self.assertEqual(self.image.location(g['record_site'], rel), ('base/src/bucket_guard.rs', 118, 21))
            self.assertEqual(self.image.location(g['once'], rel), ('library/std/src/sync/once.rs', 219, 20))
            self.assertEqual(t, min(candidates['tables'], key=lambda x: abs(x - g['record_site'])))
            self.assertEqual(g['once'], min(candidates['once'], key=lambda x: abs(x - t)))
        for p in (24, 32):
            self.assertEqual(rel[0x644d9f0+p], rel[0x644da58+p])
        rejected = Counter()
        for w in self.records:
            a, n = w['start'], w['end'] - w['start']
            raw = self.read(a, n)
            self.assertEqual(w['region'], min(range(4), key=lambda i: abs(self.groups[i]['shim'] - a)))
            for trial in w['rejected']:
                bad = bytes.fromhex(trial['code'])
                failure = compare(bad, raw, w['relocations'])
                self.assertEqual(failure, trial['comparison'])
                self.assertFalse(failure['relocation_qualified'])
                if trial['reason'] == 'same-methods':
                    self.assertEqual((a, trial['fields']['table']), (0x2c7e0b0, 0x644d9f0))
                    self.assertEqual(failure['non_relocation_difference_offsets'], [315])
                rejected[trial['reason']] += 1
        self.assertEqual(rejected, {'region-0': 7, 'region-1': 6, 'region-2': 7, 'region-3': 4, 'same-methods': 1})
