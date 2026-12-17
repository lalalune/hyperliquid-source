"""Recheck the node #115 rmp_serde Result drop niche variants against the captured bytes."""
from copy import deepcopy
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

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-rmp-result-drop-variants'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class RmpResultDropVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in reg['windows']}
        cls.pinned = reg['evidence_sha256']

    def rd(self, va, n):
        return self.elf[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]

    def dest(self, va, r):
        p = va + r['offset']
        v, = struct.unpack('<i', self.rd(p, 4))
        return v if r['kind'] in (10, 11, 23) else p + v - r['addend']

    @staticmethod
    def jt(r):
        return r['kind'] == 2 and r['symbol'].startswith('.rodata.')

    @classmethod
    def free(cls, r):
        return (r['kind'] == 4 and r['symbol'] != '_Unwind_Resume') or cls.jt(r)

    def src(self, b):
        return self.blob[b['offset']:b['offset'] + b['length']]

    def bound(self, va, body):
        return tuple(self.dest(va, r) for r in body['relocations'] if not self.free(r))

    def evidence(self, path):
        data = (ROOT / path).read_bytes()
        self.assertEqual(sha256(data).hexdigest(), self.pinned[path], path)
        return data

    def check_candidate(self, w, r):
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            self.assertEqual(w[key], r[key], key)
        self.assertEqual((w['target'], w['component']), ('node115', 'foundation'))
        ref = w['relocations']
        self.assertEqual(ref['path'], w['evidence'])
        doc = json.loads(self.evidence(ref['path']))
        self.assertEqual(doc['target_sha256'], TARGET)
        pointer = ref['pointer']
        self.assertEqual((len(pointer), pointer[0], pointer[2]), (3, 'records', 'relocations'))
        owner = doc['records'][pointer[1]]
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            self.assertEqual(owner[key], w[key], key)
        src = w['source']
        self.assertEqual(src['encoding'], 'binary')
        self.assertEqual(src['offset'], owner['source_offset'])
        self.assertEqual(src['body_sha256'], owner['source_body_sha256'])
        n = w['end'] - w['start']
        self.assertEqual(src['length'], n)
        data = self.evidence(src['path'])[src['offset']:src['offset'] + n]
        self.assertEqual(len(data), n)
        self.assertEqual(sha256(data).hexdigest(), src['body_sha256'])
        target = self.rd(w['start'], n)
        self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
        rels = owner['relocations']
        result = compare(data, target, rels)
        self.assertTrue(result['relocation_qualified'], w['id'])
        expected = owner.get('comparison', owner)
        self.assertEqual(result['raw_equal_bytes'], expected['raw_equal_bytes'])
        # Exercise every unmasked byte, including fields resolved by promotions.
        masks = {rel['offset'] + k for rel in rels for k in range(rel['width'])}
        for offset in set(range(n)) - masks:
            bad = bytearray(target)
            bad[offset] ^= 0xff
            self.assertFalse(compare(data, bytes(bad), rels)['relocation_qualified'])
        return data

    def test_registry_candidate_corruptions(self):
        for r in self.doc['records']:
            w = self.reg[r['id']]
            with self.subTest(window=r['id']):
                bad = deepcopy(w)
                bad['relocations']['pointer'][1] += 1
                with self.assertRaises((AssertionError, IndexError)):
                    self.check_candidate(bad, r)
                bad = deepcopy(w)
                bad['source']['offset'] += 1
                with self.assertRaises(AssertionError):
                    self.check_candidate(bad, r)
                bad = deepcopy(w)
                bad['source']['body_sha256'] = '0' * 64
                with self.assertRaises(AssertionError):
                    self.check_candidate(bad, r)

    def test_pins(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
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
        total = 0
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component']), (r['start'], r['end'], 'foundation'))
            # Promotions retain the original candidate; validate both revisions.
            candidate = w
            while True:
                source = self.check_candidate(candidate, r)
                if 'prior_candidate' not in candidate:
                    break
                candidate = candidate['prior_candidate']
            self.assertEqual(candidate['relocations'], {
                'path': str(HERE.relative_to(ROOT) / 'windows.json'),
                'pointer': ['records', i, 'relocations'],
            })
            b = by_symbol[r['body']]
            self.assertEqual(candidate['source']['path'], str(HERE.relative_to(ROOT) / 'bodies.bin'))
            self.assertEqual(source, self.src(b))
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
            for rel, d in zip(r['relocations'], r['relocation_destinations']):
                self.assertEqual(hex(self.dest(r['start'], rel)), d['va'])
            total += len(target)
        self.assertEqual(total, self.doc['summary']['bytes'])

    @unittest.skipUnless((ROOT / 'work/index/node-115-fde.tsv').is_file(), 'make fde-index output not present')
    def test_complete_fdes_and_local_callees(self):
        with open(ROOT / 'work/index/node-115-fde.tsv') as fh:
            fde = {int(x['start_va'], 16): int(x['end_va'], 16) for x in csv.DictReader(fh, delimiter='\t')}
        for r in self.doc['records']:
            self.assertEqual(fde.get(r['start']), r['end'], r['id'])
            for rel, d in zip(r['relocations'], r['relocation_destinations']):
                if d['symbol'].startswith('.rodata.') and rel['kind'] == 2:
                    t = int(d['va'], 16)
                    for k in range(7):
                        off, = struct.unpack('<i', self.elf[t + 4 * k:t + 4 * k + 4])
                        self.assertTrue(r['start'] <= t + off < r['end'], r['id'])
                elif not d['bound_to_registered']:
                    self.assertIn(int(d['va'], 16), fde)


if __name__ == '__main__':
    unittest.main()
