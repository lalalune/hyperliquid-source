"""Recheck node 115 same-destination duplicates of registered foundation windows against the captured bytes."""
from hashlib import sha256
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from byte_progress import compare, load_registry
from replaced_rows import ReplacedRows

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-same-destination-duplicates'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-fdup-'


class SameDestinationDuplicates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in reg['windows']}
        cls.pinned = reg['evidence_sha256']
        cls.rows = ReplacedRows(ROOT, reg)
        rows = csv.DictReader(open(ROOT / 'work/index/node-115-fde.tsv'), delimiter=chr(9))
        cls.fde = {int(r['start_va'], 16): int(r['end_va'], 16) for r in rows if r['section'] == '.text'}

    def rd(self, va, n):
        return self.elf[va - 0x1000:va - 0x1000 + n]

    def dests(self, va, rl):
        return [va + r['offset'] + struct.unpack('<i', self.rd(va + r['offset'], 4))[0] - r['addend'] for r in rl]

    def test_pins(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
        self.assertFalse(self.doc['captured_binary_executed'])
        path = str((HERE / 'windows.json').relative_to(ROOT))
        self.assertEqual(self.pinned[path], sha256((HERE / 'windows.json').read_bytes()).hexdigest())

    def test_records(self):
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            canon = self.reg[r['canonical']]
            n = r['end'] - r['start']
            self.assertEqual((w['start'], w['end'], w['component']), (r['start'], r['end'], 'foundation'))
            self.assertEqual(canon['component'], 'foundation')
            self.assertEqual(w.get('dependency'), canon.get('dependency'))
            self.assertEqual(self.fde[r['start']], r['end'])
            self.assertEqual(canon['end'] - canon['start'], n)
            # A later packet may own either window with a better body. It keeps the row checked here.
            s = r['source']
            ref = {'path': str((HERE / 'windows.json').relative_to(ROOT)), 'pointer': ['records', i, 'relocations']}
            w = self.rows.pinned(w, lambda x: x.get('relocations') == ref)
            canon = self.rows.pinned(canon, lambda x: (x['source']['path'], x['source'].get('offset', 0))
                                     == (s['path'], s.get('offset', 0)))
            self.assertEqual((s['path'], s.get('offset', 0)), (canon['source']['path'], canon['source'].get('offset', 0)))
            self.assertEqual((r['source_offset'], r['source_body_sha256']), (s.get('offset', 0), s['body_sha256']))
            self.assertFalse(s['path'].endswith('placed.bin'))
            src = (ROOT / s['path']).read_bytes()[s['offset']:s['offset'] + s.get('length', n)]
            if s.get('body_sha256'):
                self.assertEqual(sha256(src).hexdigest(), s['body_sha256'])
            t = self.rd(r['start'], n)
            self.assertEqual(sha256(t).hexdigest(), w['target_body_sha256'])
            rl = r['relocations']
            res = compare(src, t, rl)
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            self.assertTrue(compare(src, self.rd(canon['start'], n), rl)['relocation_qualified'])
            self.assertEqual(self.dests(r['start'], rl), self.dests(canon['start'], rl))
            self.assertEqual([hex(d) for d in self.dests(r['start'], rl)], r['destinations'])
            masks = {x['offset'] + k for x in rl for k in range(4)}
            probe = next(o for o in range(n) if o not in masks)
            bad = bytearray(t); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), rl)['relocation_qualified'])

    def test_no_overlap(self):
        mine = [w for w in self.reg.values() if w['id'].startswith(PREFIX)]
        self.assertEqual(len(mine), len(self.doc['records']))
        others = sorted((w['start'], w['end'], w['id']) for w in self.reg.values() if w['target'] == 'node115' and not w['id'].startswith(PREFIX))
        for w in mine:
            self.assertFalse([o for o in others if o[0] < w['end'] and w['start'] < o[1]])


if __name__ == '__main__':
    unittest.main()
