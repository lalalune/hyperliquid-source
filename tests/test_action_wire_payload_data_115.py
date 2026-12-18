"""#3912, #115. Whole-FDE placement, independent Rust inputs and negative controls."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-payload-data'
sys.path.insert(0, str(HERE))
import payload_data as proof
from payload_data import data, links, TRIAL


class PayloadData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.obj = json.loads((HERE/'trial.json').read_bytes())
        cls.report, cls.archive, cls.log = proof.analyze(cls.image, cls.obj)
        cls.records = cls.report['records']
        cls.starts, cls.pool, cls.rust, cls.raw = links.inputs(cls.image)
        cls.pool[TRIAL], cls.rust[TRIAL], cls.raw[TRIAL] = proof.trial(cls.image, cls.obj)
        cls.prior = proof.previous()
        cls.prior[TRIAL] = None, cls.rust[TRIAL], cls.obj['relocations']
        sec = cls.image.named['.rodata']
        cls.base = sec['address']
        cls.ro = cls.image.blob[sec['offset']:sec['offset']+sec['size']]
        cls.groups, cls.fixed, _ = proof.constants(cls.base, cls.ro, cls.pool)
        cls.sites = proof.sites(cls.pool, cls.groups)

    def test_replay_and_population(self):
        for name, text in data.render(self.report, self.archive, self.log).items():
            self.assertEqual((HERE/name).read_bytes(), text.encode(), name)
        self.assertEqual(len(self.log.splitlines()), 3356)
        self.assertEqual(len(self.pool), 476)
        self.assertEqual(len(self.prior), 329)
        self.assertEqual(len(self.records), 327)
        self.assertEqual(len(self.archive), 223497)
        self.assertEqual(self.report['before']['raw_equal_bytes'], 207916)
        self.assertEqual(self.report['after']['raw_equal_bytes'], 216690)
        self.assertEqual(self.report['after']['raw_equal_windows'], 45)
        self.assertEqual(self.report['after']['relocation_qualified_windows'], 327)
        self.assertEqual(sum(r['end']-r['start'] for r in self.records if r['after']['raw_equal']), 26414)
        self.assertEqual(Counter(f['kind'] for r in self.records for f in r['relocations']),
                         {2: 338, 4: 1495, 9: 17})

    def test_owned_writer(self):
        r, = [r for r in self.records if r['start'] == TRIAL]
        self.assertEqual((r['parent'], r['arms'], r['end']), (0x36b3f80, [55], 0x36ab45e))
        self.assertEqual(r['relocations'], [])
        self.assertEqual(self.archive[r['source_offset']:r['source_offset']+814], self.raw[TRIAL])
        self.assertEqual(self.fixed[TRIAL, 309], ('four-keys', 0x79cff4))
        self.assertEqual(self.fixed[TRIAL, 476], ('four-keys', 0x79d014))
        votes = self.report['trial_call_options']
        self.assertEqual(Counter(links.decide(opts)[1] for opts in votes.values()),
                         {0x41c6610: 7, 0x43bd910: 7})
        for addr, counts in ((0x41c6610, (7, 7)), (0x43bd910, (8, 8))):
            self.assertEqual(self.image.exact_fde(addr)[0], addr)
            self.assertEqual(sum(opts == {addr: counts} for opts in votes.values()), 7)
        with self.assertRaisesRegex(ValueError, 'trial identity'):
            proof.trial(self.image, dict(self.obj, symbol='other'))
        body = bytearray(self.rust[TRIAL])
        body[0] ^= 1
        with self.assertRaisesRegex(ValueError, 'trial extent'):
            proof.trial(self.image, dict(self.obj, body=body.hex()))
        with self.assertRaisesRegex(ValueError, 'withdrawn record'):
            proof.trial(self.image, dict(self.obj, body=body.hex(), source_body_sha256=data.sha(body)))

    def test_shift_each_resolved_link_and_recover_input(self):
        count = 0
        for r in self.records:
            a, pos = r['start'], r['source_offset']
            self.assertEqual(self.image.exact_fde(a), (a, r['end']))
            source = bytearray(self.archive[pos:pos+r['end']-a])
            before, raw = self.prior[a], self.raw[a]
            self.assertEqual(proof.compare(source, raw, r['relocations']), r['after'])
            self.assertEqual(data.sha(source), r['source_body_sha256'])
            reset = bytearray(source)
            for f in before[2]:
                off = f['offset']
                if f in r['relocations']:
                    self.assertEqual(source[off:off+4], bytes(4))
                    continue
                if a != TRIAL:
                    self.assertEqual(f['kind'], 2)
                changed = bytearray(source)
                changed[off] ^= 8
                self.assertFalse(proof.compare(changed, raw, r['relocations'])['relocation_qualified'])
                reset[off:off+4] = bytes(4)
                count += 1
            self.assertEqual(reset, before[1])
            self.assertEqual(data.sha(reset), r['prior_sha256'])
        self.assertEqual(count, 2206)

    def test_siblings_exclude_entire_body_class(self):
        for a, row in self.pool.items():
            args = (a, self.pool, self.groups, self.fixed, self.sites)
            expected = proof.predict_one(*args, self.raw)
            others = {p: body for p, body in self.raw.items()
                      if self.pool[p]['source_body_sha256'] != row['source_body_sha256']}
            self.assertNotIn(a, others)
            self.assertEqual(expected, proof.predict_one(*args, others))
            for off, (prediction, peers, _) in expected.items():
                for dest, starts in peers.items():
                    self.assertEqual(dest, links.word(self.raw[a], a, off))
                    for p in starts:
                        self.assertNotEqual(p, TRIAL)
                        self.assertNotEqual(row['parent'], self.pool[p]['parent'])
                        self.assertEqual(row['symbol'], self.pool[p]['symbol'])
                        self.assertEqual(self.groups[a], self.groups[p])
                if prediction and prediction[0] == 'sibling':
                    self.assertEqual(len(peers), 1)
                    self.assertIn(prediction[1], peers)

    def test_conflicting_peer_and_wrong_generalizations(self):
        row = self.pool[TRIAL]
        refs = self.sites[self.groups[TRIAL], b'perpCrossBaseRate']
        peers, _ = proof.choices(row, refs, self.pool, self.raw)
        self.assertEqual(set(peers), {0x79cff4})
        self.assertEqual(len(peers[0x79cff4]), 2)
        other, off = next((s, o) for s, o in refs if s in peers[0x79cff4])
        corrupt = dict(self.raw)
        corrupt[other] = bytearray(self.raw[other])
        corrupt[other][off] ^= 8
        decision, peers, _ = proof.predict_one(TRIAL, self.pool, self.groups, {}, self.sites, corrupt)[309]
        self.assertEqual(len(peers), 2)
        self.assertIsNone(decision)
        self.assertEqual(self.report['cross_symbol'], {'correct': 473, 'incorrect': 7})
        self.assertEqual(Counter(bytes.fromhex(r['value']) for r in self.report['counterexamples']),
                         {b'usd': 3, b'nonce': 2, b'destination': 2})
        for err in self.report['counterexamples']:
            a, off = err['start'], err['offset']
            self.assertEqual(err['actual'], links.word(self.raw[a], a, off))
            self.assertNotEqual(err['actual'], err['predicted'])

    def test_switch_must_match_every_entry_and_be_unique(self):
        matches = proof.tables(self.base, self.ro, self.pool)
        self.assertEqual(len(matches), 32)
        (a, off), pos = next(iter(matches.items()))
        mini = {a: self.pool[a]}
        broken = bytearray(self.ro)
        broken[pos-self.base+4] ^= 1
        with self.assertRaisesRegex(ValueError, 'missing switch'):
            proof.tables(self.base, broken, mini)
        offsets, = [v for o, k, v in proof.fields(mini[a]) if o == off]
        extra = self.ro + bytes(-len(self.ro) % 4)
        duplicate = b''.join(struct.pack('<i', a+x-self.base-len(extra)) for x in offsets)
        with self.assertRaisesRegex(ValueError, 'duplicate switch'):
            proof.tables(self.base, extra+duplicate, mini)

    def test_historical_window_chain(self):
        history = HERE.with_name('RE-005-i3912-action-compiler-windows')/'historical.json'
        windows = json.loads(history.read_bytes())
        selected = [w for w in windows if w['target'] == 'node115' and w['start'] in self.prior]
        index = {w['start']: w for w in selected}
        self.assertEqual(len(selected), len(index))
        path = str(HERE.relative_to(ROOT)/'comparison.json')
        for i, r in enumerate(self.records):
            a = r['start']
            w = index[a]
            while w['evidence'] != path:
                w = w['prior_candidate']
            self.assertEqual(w['relocations'], dict(path=path, pointer=['records', i, 'relocations']))
            self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['component'], 'action-wire')
            old = w['prior_candidate']
            self.assertEqual(old['source']['body_sha256'], r['prior_sha256'])
            self.assertEqual(old['id'], w['id'])
            if a == TRIAL:
                self.assertEqual(w['id'], 'node115-fp-i3912-alt-layout-36ab130')
                self.assertEqual(old['relocations']['pointer'], ['records', 6, 'relocations'])
                self.assertIn('RE-005-i3912-alt-serializers-layouts/', old['evidence'])
            else:
                self.assertEqual(old['relocations']['pointer'], ['records', r['prior_record'], 'relocations'])


if __name__ == '__main__':
    unittest.main()
