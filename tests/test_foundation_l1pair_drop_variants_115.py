"""Recheck the node #115 pairs of capacity-niche deque-or-map drop variants against the captured bytes."""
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

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-l1pair-drop-variants'
WAVE = HERE.parent / 'RE-001-i3906-foundation-relocations-wave3'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class L1PairDropVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        cls.wave = json.loads((WAVE / 'comparison.json').read_text())
        cls.placed = (WAVE / 'placed.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in reg['windows']}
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

    def check_owner(self, w, r, index, evidence, archive, source, target):
        path = str(evidence.relative_to(ROOT))
        self.assertEqual((w['id'], w['start'], w['end']), (r['id'], r['start'], r['end']))
        self.assertEqual((w['target'], w['component'], w['dependency']), ('node115', 'foundation', 'rust-core'))
        self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
        self.assertEqual(w['target_body_sha256'], sha256(target).hexdigest())
        self.assertEqual(w['evidence'], path)
        self.assertEqual(w['relocations'], {'path': path, 'pointer': ['records', index, 'relocations']})
        self.assertEqual(w['source'], {
            'path': str(archive.relative_to(ROOT)), 'encoding': 'binary', 'offset': r['source_offset'],
            'length': len(target), 'body_sha256': r['source_body_sha256']})
        self.assertEqual(sha256(source).hexdigest(), r['source_body_sha256'])

    def check_wave3(self, w, r, j, current, source, target):
        off = current['source_offset']
        placed = self.placed[off:off + len(target)]
        self.check_owner(w, current, j, WAVE / 'comparison.json', WAVE / 'placed.bin', placed, target)
        self.assertEqual((w['start'], w['end']), (r['start'], r['end']))
        self.assertEqual(current['length'], len(target))
        self.assertEqual(current['component'], w['component'])
        self.assertEqual(current['baseline_raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
        # Six fields are now literal. Only the drop call at +344 remains unresolved.
        self.assertEqual((current['placed_reloc_count'], current['surviving_reloc_count']), (6, 1))
        self.assertEqual(current['relocations'], [{'offset': 344, 'kind': 4, 'width': 4, 'addend': -4}])
        self.assertIn(current['relocations'][0], r['relocations'])
        self.assertEqual(placed[344:348], source[344:348])
        result = compare(placed, target, current['relocations'])
        self.assertTrue(result['relocation_qualified'], r['id'])
        self.assertEqual(result['raw_equal_bytes'], current['raw_equal_bytes'])
        bad = bytearray(target)
        bad[r['relocations'][0]['offset']] ^= 0xFF
        self.assertFalse(compare(placed, bytes(bad), current['relocations'])['relocation_qualified'])

    def test_recompare_bindings_and_negative_control(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        by_symbol = {b['symbol']: b for b in self.bodies}
        # Derive the expected owners independently from the Wave 3 shard records.
        upgrades = {r['id']: (j, r) for j, r in enumerate(self.wave['records'])
                    if r['shard'] == 'foundation-l1pair-drop-variants.json'}
        self.assertEqual(len(upgrades), 23)
        total = 0
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            b = by_symbol[r['body']]
            target = self.rd(r['start'], r['end'] - r['start'])
            def _find_by_ev(node, ev_rel):
                cur = node
                while isinstance(cur, dict):
                    if cur.get('evidence') == ev_rel:
                        return cur
                    cur = cur.get('prior_candidate')
                return None
            original = _find_by_ev(w, str((HERE / 'windows.json').relative_to(ROOT)))
            self.assertIsNotNone(original, r['id'])
            self.assertEqual((original['start'], original['end'], original['target_body_sha256']),
                             (w['start'], w['end'], w['target_body_sha256']))
            self.check_owner(original, r, i, HERE / 'windows.json', HERE / 'bodies.bin', self.src(b), target)
            self.assertEqual(b['offset'], r['source_offset'])
            self.assertEqual(len(r['relocations']), 7)
            self.assertEqual(r['relocations'], [{k: v for k, v in rel.items() if k != 'symbol'}
                                                for rel in b['relocations']])
            res = compare(self.src(b), target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(self.src(b), bytes(bad), r['relocations'])['relocation_qualified'])
            if r['id'] in upgrades:
                j, current = upgrades.pop(r['id'])
                w3 = _find_by_ev(w, str((WAVE / 'comparison.json').relative_to(ROOT)))
                self.assertIsNotNone(w3, r['id'])
                self.check_wave3(w3, r, j, current, self.src(b), target)
            c = self.reg[r['binding_window']]
            n = c['end'] - c['start']
            cb = [x for x in self.bodies if x['length'] == n and self.bound(c['start'], x) == self.bound(r['start'], b) and compare(self.src(x), self.rd(c['start'], n), x['relocations'])['relocation_qualified']]
            self.assertTrue(cb)
            self.assertEqual(self.bound(r['start'], b), self.bound(c['start'], cb[0]), r['id'])
            for rel, d in zip(r['relocations'], r['relocation_destinations'], strict=True):
                self.assertEqual(rel['offset'], d['offset'])
                self.assertEqual(hex(self.dest(r['start'], rel)), d['va'])
            total += len(target)
        self.assertFalse(upgrades)
        self.assertEqual(total, self.doc['summary']['bytes'])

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
