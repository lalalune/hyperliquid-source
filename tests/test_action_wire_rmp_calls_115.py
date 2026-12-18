"""RE-005 #3912. Check predicted calls to Rust inline-maps serializers on node #115."""
from collections import Counter
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-rmp-calls'
sys.path.insert(0, str(HERE))
import rmp_calls as rmp
from rmp_calls import calls, data


class RmpCalls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.log = rmp.analyze(cls.image)
        cls.rows = cls.report['records']
        cls.objects = rmp.load_objects()
        cls.inputs, cls.sites, cls.symbols, _ = calls.compiler()

    def test_reproduction(self):
        for name, text in data.render(self.report, self.archive, self.log).items():
            self.assertEqual(data.sha((HERE/name).read_bytes()), data.sha(text.encode()), name)
        for name, raw in rmp.encode(self.objects).items():
            self.assertEqual(data.sha((HERE/name).read_bytes()), data.sha(raw), name)
        self.assertEqual((self.report['templates'], self.report['symbol_fde_matches']), (908, 519))
        self.assertEqual((len(self.rows), len(self.archive)), (6, 63696))
        self.assertEqual([r['placed'] for r in self.rows], [9, 4, 4, 11, 5, 12])
        self.assertEqual(sum(r['before']['raw_equal_bytes'] for r in self.rows), 63010)
        self.assertEqual(sum(r['after']['raw_equal_bytes'] for r in self.rows), 63161)
        self.assertTrue(all(r['after']['relocation_qualified'] and not r['after']['raw_equal'] for r in self.rows))
        counts = Counter(line.split('\t')[3] for line in self.log.splitlines()[1:])
        self.assertEqual(counts, dict(new=45, ambiguous=13, unresolved=138))

    def test_same_code_different_references(self):
        self.assertEqual(len({(sym, body) for (sym, _), (body, _) in self.objects.items()}), 890)
        name, key = next(iter(self.objects))
        body, pairs = self.objects[name, key]
        fake = copy.deepcopy(pairs)
        fake[0][0]['addend'] = 0
        with self.assertRaisesRegex(ValueError, 'digest'):
            rmp.decode([[name, key, len(body), fake]], body)
        with self.assertRaisesRegex(ValueError, 'compiler field'):
            rmp.decode([[name, rmp.identity(body, fake), len(body), fake]], body)
        with self.assertRaisesRegex(ValueError, 'digest'):
            rmp.decode([[name, key, len(body), pairs]], body[:-1])

    def test_disjoint_matches_and_families(self):
        red = calls.redact(self.image, self.inputs, 0xa5)
        aliases = no_literals = 0
        for row in self.rows:
            start = row['start']
            for arm in row['arms']:
                if len(arm['candidates']) != 1:
                    continue
                proof, = arm['candidates']
                addr, key = proof['address'], proof['object_id']
                self.assertEqual(proof['new_templates'], [key])
                self.assertNotIn(addr, self.inputs)
                body, pairs = self.objects[self.symbols[arm['index']], key]
                no_literals += not any(v[0] == 'bytes' for _, v in pairs)
                self.assertEqual(red.exact_fde(addr), (addr, addr+len(body)))
                edges = calls.match(red, addr, body, pairs)
                self.assertIn((calls.WRITE, row['family']['anchor'], proof['offset']), edges)
                damaged = bytes([body[0]^1])+body[1:]
                self.assertIsNone(calls.match(red, addr, damaged, pairs))
                for index in proof['other_arms']:
                    aliases += 1
                    self.assertNotEqual(index, arm['index'])
                    self.assertNotIn(index, [a['index'] for a in row['arms']])
                    self.assertIn(index, self.sites[start])
        self.assertEqual((aliases, no_literals), (9, 34))

    def test_reverse_placements_and_shift_each(self):
        history = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows/historical.json'
        live = {w['start']: w for w in json.loads(history.read_bytes())}
        shifts = 0
        for i, r in enumerate(self.rows):
            start, size, pos = r['start'], r['end']-r['start'], r['source_offset']
            win = live[start]
            if win['evidence'] == 'research/work-items/RE-005-i3912-action-rmp-fields/comparison.json':
                win = win['prior_candidate']
                self.assertEqual(win['evidence'], 'research/work-items/RE-005-i3912-action-rmp-calls/comparison.json')
            prior = win['prior_candidate']
            for key in ('id', 'start', 'end', 'source_kind', 'component', 'target', 'target_body_sha256'):
                self.assertEqual(win[key], prior[key])
            self.assertEqual(ROOT/prior['evidence'], rmp.PREV/'comparison.json')
            self.assertEqual(ROOT/win['evidence'], HERE/'comparison.json')
            self.assertEqual(ROOT/win['source']['path'], HERE/'placed.hex')
            self.assertEqual(win['relocations'], dict(path=win['evidence'], pointer=['records', i, 'relocations']))
            body = self.archive[pos:pos+size]
            self.assertEqual(pos, win['source']['offset'])
            self.assertEqual(data.sha(body), win['source']['body_sha256'])
            p = self.image.offset(start)
            target = self.image.blob[p:p+size]
            restored = bytearray(body)
            masks = {f['offset'] for f in r['relocations']}
            for arm in r['arms']:
                off = arm['offset']
                self.assertEqual(off in masks, len(arm['candidates']) != 1)
                if off in masks:
                    continue
                proof, = arm['candidates']
                bad = bytearray(body)
                delta = proof['address']+8-(start+off+4)
                bad[off:off+4] = delta.to_bytes(4, 'little', signed=True)
                self.assertFalse(data.compare(bad, target, r['relocations'])['relocation_qualified'])
                restored[off:off+4] = bytes(4)
                shifts += 1
            self.assertEqual(data.sha(restored), prior['source']['body_sha256'])
        self.assertEqual(shifts, 45)


if __name__ == '__main__':
    unittest.main()
