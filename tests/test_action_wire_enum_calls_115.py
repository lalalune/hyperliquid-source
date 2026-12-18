"""Node #115 Action dispatch. Check the full JSON FDEs and each tagged enum."""
from collections import Counter
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-enum-calls'
sys.path.insert(0, str(HERE))
import enum_calls as enum
from enum_calls import calls, data


class EnumCalls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.log = enum.analyze(cls.image)
        cls.rows = cls.report['records']
        cls.proofs = [p for row in cls.rows for a in row['arms'] for p in a['candidates']]
        cls.hidden = calls.redact(cls.image, calls.compiler()[0], 0xa5)

    def test_regenerate_and_compare(self):
        for path, text in data.render(self.report, self.archive, self.log).items():
            self.assertEqual(data.sha((HERE/path).read_bytes()), data.sha(text.encode()), path)
        self.assertEqual(Counter(p['kind'] for p in self.proofs), dict(enum=55, named=63, signer=1, unit=6))
        self.assertEqual((len(self.rows), len(self.archive), len(self.log.splitlines())-1), (11, 112264, 125))
        self.assertEqual(sum(r['before']['raw_equal_bytes'] for r in self.rows), 111139)
        self.assertEqual(sum(r['after']['raw_equal_bytes'] for r in self.rows), 111578)
        self.assertEqual(sum(len(r['relocations']) for r in self.rows), 196)
        full = [r for r in self.rows if not r['relocations']]
        self.assertEqual([r['start'] for r in full], list(data.SOURCES[data.ALT][2]))
        self.assertEqual(sum(r['end']-r['start'] for r in full), 48568)
        for row in full:
            self.assertTrue(row['after']['raw_equal'])
            self.assertEqual(row['source_body_sha256'], row['target_body_sha256'])

    def test_historical_placement_and_each_shift(self):
        history = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows/historical.json'
        live = {w['start']: w for w in json.loads(history.read_bytes())}
        count = 0
        for i, r in enumerate(self.rows):
            start = r['start']
            win = live[start]
            if win['evidence'] == 'research/work-items/RE-005-i3912-action-rmp-fields/comparison.json':
                win = win['prior_candidate']
                self.assertEqual(win['evidence'], 'research/work-items/RE-005-i3912-action-rmp-calls/comparison.json')
            if win['evidence'] == 'research/work-items/RE-005-i3912-action-rmp-calls/comparison.json':
                win = win['prior_candidate']
                self.assertEqual(ROOT/win['evidence'], HERE/'comparison.json')
            old = win['prior_candidate']
            for key in ('id', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source_kind'):
                self.assertEqual(win[key], old[key])
            self.assertEqual(ROOT/win['evidence'], HERE/'comparison.json')
            self.assertEqual(ROOT/win['source']['path'], HERE/'placed.hex')
            self.assertEqual(win['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(win['relocations']['path'], win['evidence'])
            self.assertEqual(ROOT/old['evidence'], enum.PRIOR/'comparison.json')
            self.assertEqual(old['source']['body_sha256'], r['prior_sha256'])
            self.assertEqual(win['source']['offset'], r['source_offset'])
            length = r['end']-start
            pos = r['source_offset']
            body = self.archive[pos:pos+length]
            self.assertEqual(data.sha(body), win['source']['body_sha256'])
            pos = self.image.offset(start)
            raw = self.image.blob[pos:pos+length]
            restored = bytearray(body)
            for arm in r['arms']:
                off = arm['offset']
                if not arm['candidates']:
                    self.assertIn(off, [f['offset'] for f in r['relocations']])
                    continue
                proof, = arm['candidates']
                corrupt = bytearray(body)
                shifted = proof['address']+8-(start+off+4)
                corrupt[off:off+4] = shifted.to_bytes(4, 'little', signed=True)
                self.assertFalse(data.compare(corrupt, raw, r['relocations'])['relocation_qualified'])
                restored[off:off+4] = bytes(4)
                count += 1
            self.assertEqual(data.sha(restored), r['prior_sha256'])
        self.assertEqual(count, 125)

    def test_every_table_entry_and_variant_setup(self):
        corruptions = variants = 0
        for p in self.proofs:
            if p['kind'] != 'enum':
                continue
            start = p['address']
            insns = enum.instructions(self.hidden, start)
            size = self.report['schemas'][p['index']]['size']
            addr = p['table']
            self.assertEqual(enum.jump_table(self.hidden, insns, size), (addr, p['cells']))
            for j in range(size):
                pos = self.hidden.offset(addr)+4*j
                original = self.hidden.blob[pos:pos+4]
                try:
                    self.hidden.blob[pos:pos+4] = bytes(4)
                    self.assertIsNone(enum.table_entries(self.hidden, addr, size, insns))
                    corruptions += 1
                finally:
                    self.hidden.blob[pos:pos+4] = original
            for w in p['witnesses']:
                pc = p['cells'][w['slot']]
                self.assertEqual(w['entry'], pc)
                for key, why in [(w['name']+'x', 'length'), ('!'*w['length'], 'literal')]:
                    with self.assertRaisesRegex(ValueError, why):
                        enum.trace(self.hidden, insns, pc, key, p['helper'])
                with self.assertRaisesRegex(ValueError, 'wrong variant helper'):
                    enum.trace(self.hidden, insns, pc, w['name'], p['helper']+8)
                variants += 1
        self.assertEqual((corruptions, variants), (1749, 605))

    def test_unit_body_and_name_controls(self):
        for p in self.proofs:
            start, helper = p['address'], p['helper']
            if p['kind'] == 'unit':
                self.assertEqual(enum.unit_shape(self.hidden, start, helper), p)
                pos = self.hidden.offset(p['braces'][0][0])
                size = enum.instructions(self.hidden, start)[p['braces'][0][0]].size
                try:
                    self.hidden.blob[pos+size-1] ^= 1
                    self.assertIsNone(enum.unit_shape(self.hidden, start, helper))
                finally:
                    self.hidden.blob[pos+size-1] ^= 1
            if p['kind'] == 'named':
                self.assertEqual(enum.struct_name(self.hidden, start, helper), p)
                pos = self.hidden.offset(p['key'])
                try:
                    self.hidden.blob[pos] ^= 0x80
                    self.assertIsNone(enum.struct_name(self.hidden, start, helper))
                finally:
                    self.hidden.blob[pos] ^= 0x80
            if p['kind'] == 'signer':
                self.assertEqual(enum.signer(self.hidden, helper, {start}), p)
                with self.assertRaisesRegex(ValueError, 'signer ambiguity'):
                    enum.signer(self.hidden, helper+8, {start})


if __name__ == '__main__':
    unittest.main()
