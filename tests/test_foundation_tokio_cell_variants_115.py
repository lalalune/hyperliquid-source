"""Recheck the node #115 tokio task Cell drop and dealloc variants against the captured bytes."""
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

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-tokio-cell-variants'
WAVE3 = HERE.parent / 'RE-001-i3906-foundation-relocations-wave3'
# The four shutdown placements have their own record indices in comparison.json.
PLACEMENTS = {0x1488e60: 5, 0x1489190: 6, 0x1489c10: 7, 0x1489e20: 8}
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class TokioCellVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        cls.wave = json.loads((WAVE3 / 'comparison.json').read_bytes())
        cls.placed = (WAVE3 / 'placed.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in as_registered(reg['windows'], WAVE3.name)}
        cls.pinned = reg['evidence_sha256']

    def rd(self, va, n):
        return self.elf[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]

    def dest(self, va, r):
        p = va + r['offset']
        v, = struct.unpack('<i', self.rd(p, 4))
        return v if r['kind'] in (10, 11, 23) else p + v - r['addend']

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
        for path in (HERE / 'windows.json', HERE / 'bodies.bin', WAVE3 / 'comparison.json', WAVE3 / 'placed.bin'):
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

    def check_owner(self, w, r, index, evidence, archive):
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            self.assertEqual(w[key], r[key])
        self.assertEqual((w['target'], w['component'], w['dependency']), ('node115', 'foundation', 'vendored-crates'))
        self.assertEqual(w['evidence'], str(evidence.relative_to(ROOT)))
        self.assertEqual(w['relocations'], {'path': w['evidence'], 'pointer': ['records', index, 'relocations']})
        self.assertEqual(w['source'], {
            'path': str(archive.relative_to(ROOT)), 'encoding': 'binary', 'offset': r['source_offset'],
            'length': r['end'] - r['start'], 'body_sha256': r['source_body_sha256'],
        })

    def check_placement(self, w, r, source, target):
        j = PLACEMENTS[r['start']]
        placed = self.wave['records'][j]
        self.check_owner(w, placed, j, WAVE3 / 'comparison.json', WAVE3 / 'placed.bin')
        for key in ('id', 'start', 'end', 'target_body_sha256'):
            self.assertEqual(placed[key], r[key])
        off = placed['source_offset']
        body = self.placed[off:off + placed['length']]
        self.assertEqual(sha256(body).hexdigest(), placed['source_body_sha256'])
        # Only placed fields may change from the object. They must now match
        # the target without masking, leaving just the surviving relocations.
        remaining = placed['relocations']
        changed = [x for x in r['relocations'] if x not in remaining]
        self.assertEqual(remaining, [x for x in r['relocations'] if x not in changed])
        self.assertEqual(len(changed), placed['placed_reloc_count'])
        self.assertEqual(len(remaining), placed['surviving_reloc_count'])
        self.assertTrue(compare(source, body, changed)['relocation_qualified'])
        result = compare(body, target, remaining)
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual(result['raw_equal_bytes'], placed['raw_equal_bytes'])
        self.assertEqual(placed['baseline_raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
        bad = bytearray(body)
        bad[changed[0]['offset']] ^= 1
        self.assertFalse(compare(bytes(bad), target, remaining)['relocation_qualified'])

    def test_recompare_bindings_and_negative_control(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        by_symbol = {b['symbol']: b for b in self.bodies}
        total = 0
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            if r['start'] not in PLACEMENTS:
                w, = as_registered([w], HERE.name)
            b = by_symbol[r['body']]
            target = self.rd(r['start'], r['end'] - r['start'])
            if r['start'] in PLACEMENTS:
                self.check_placement(w, r, self.src(b), target)
                w = w['prior_candidate']
            self.check_owner(w, r, i, HERE / 'windows.json', HERE / 'bodies.bin')
            self.assertEqual((b['offset'], b['body_sha256']), (r['source_offset'], r['source_body_sha256']))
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
            for d in r['relocation_destinations']:
                if not d['bound_to_registered']:
                    self.assertIn(int(d['va'], 16), fde)


if __name__ == '__main__':
    unittest.main()
