"""RE-005 #3912. Independent peer selection and whole-payload checks on node #115."""
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-payload-links'
sys.path.insert(0, str(HERE))
import payload_links as links
from payload_links import data


class PayloadLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.log = links.analyze(cls.image)
        cls.starts, cls.pool, cls.rust, cls.raw = links.inputs(cls.image)
        cls.sites = links.peer_sites(cls.pool)
        cls.choices = links.predict(cls.pool, cls.raw)
        cls.rows = cls.report['records']

    def test_historical_inputs_and_current_schema_agree(self):
        sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-rmp-fields')))
        import rmp_fields as fields
        from rmp_fields import enum_calls
        symbols = links.calls.compiler()[2]
        original = links.calls.audited_serializers()
        self.assertEqual(len(original), 4057)
        self.assertIn(0x36ab130, {r['start'] for r in original})
        self.assertNotIn(0x36ab130, self.pool)
        self.assertIn('spec: Unvalidated<TokenSpec>,', (fields.SRC/'deploy.rs').read_text(encoding='utf-8'))

        def current(module):
            return (fields.SRC/(module+'.rs')).read_text(encoding='utf-8')

        def read(analyze, source):
            """The schema without its file digests, and those digests by module."""
            with patch.object(enum_calls, 'schema_source', source):
                found = analyze(symbols)
            digests = {}
            for row in found.values():
                digests[row['module']] = row.pop('source_sha256')
                if 'element' in row:
                    digests['types'] = row['element'].pop('source_sha256')
            return found, digests

        frozen = enum_calls.schema_source
        # The live crate may change around the declarations that the reports used, not in them.
        for analyze, module, declared, other in (
                (enum_calls.schema, 'deploy', 'SetPerpAnnotation {', 'SetPerpAnnotations {'),
                (fields.schemas, 'types', 'pub struct Cancel {\n    pub a:', 'pub struct Cancel {\n    pub b:')):
            old, before = read(analyze, frozen)
            live, now = read(analyze, current)
            self.assertEqual(old, live)
            self.assertEqual(before, {m: links.sha(frozen(m).encode()) for m in before})
            self.assertNotEqual(before[module], now[module])

            def damaged(name):
                text = current(name)
                if name == module:
                    self.assertEqual(text.count(declared), 1)
                    text = text.replace(declared, other)
                return text

            self.assertNotEqual(old, read(analyze, damaged)[0])

        # The signer enum is found by its three labels alone.
        for source in (frozen, current):
            body = source('user').split('pub enum CSignerAction {', 1)[1].split('\n    }', 1)[0]
            self.assertEqual(re.findall(r'#\[serde\(rename = "(\w+)"\)\]', body), ['unjailSelf', 'jailSelf', 'voteJail'])

    def test_peer_ordinals_and_live_records(self):
        live = json.loads((data.ALT/'comparison.json').read_bytes())['records']
        by_start = {r['start']: (i, r) for i, r in enumerate(live)}
        prior = links.historical_indices(live)
        self.assertEqual(len(prior), 4114)
        self.assertEqual(sum(by_start[a][0] != prior[a] for a in self.pool), 399)
        for a, row in self.pool.items():
            self.assertEqual(row['index'], prior[a])
            self.assertEqual(by_start[a][1], {k: row[k] for k in by_start[a][1]})
        with self.assertRaisesRegex(ValueError, 'historical addresses'):
            links.historical_indices(live[1:])

    def test_replay_and_extents(self):
        for name, text in data.render(self.report, self.archive, self.log).items():
            self.assertEqual((HERE/name).read_bytes(), text.encode(), name)
        self.assertEqual(len(self.log.splitlines()), 5710)
        self.assertEqual(len(self.pool), 475)
        self.assertEqual([r['start'] for r in self.rows], self.starts)
        self.assertEqual(len({r['parent'] for r in self.rows}), 11)
        self.assertEqual(len(self.archive), 223649)
        self.assertEqual(self.report['before']['raw_equal_bytes'], 198138)
        self.assertEqual(self.report['after']['raw_equal_bytes'], 208089)
        self.assertEqual(self.report['after']['relocation_qualified_windows'], 328)
        self.assertEqual(self.report['after']['raw_equal_windows'], 0)
        self.assertEqual(self.report['registered'], dict(absent=273, conflict=940, sparse=301,
                                                        direct=2214, relative=421, external=58))
        self.assertEqual(Counter(f['kind'] for r in self.rows for f in r['relocations']),
                         {2: 2534, 4: 1497, 9: 17})

    def test_poison_all_same_symbol_and_same_body_copies(self):
        repeats = twins = 0
        for start, row in self.pool.items():
            held = [a for a, p in self.pool.items() if p['symbol'] == row['symbol']
                    or p['source_body_sha256'] == row['source_body_sha256']]
            self.assertIn(start, held)
            repeats += sum(self.pool[a]['source_body_sha256'] != row['source_body_sha256'] for a in held)
            twins += sum(self.pool[a]['symbol'] != row['symbol'] for a in held)
            for fill in (0, 255):
                raw = self.raw.copy()
                for addr in held:
                    raw[addr] = bytes([fill])*len(raw[addr])
                self.assertEqual(links.candidates(row, self.pool, self.sites, raw), self.choices[start])
        self.assertGreater(repeats, 0)
        self.assertGreater(twins, 0)

    def test_conflict_and_count_boundaries(self):
        self.assertEqual(links.decide({}), ('absent', None))
        self.assertEqual(links.decide({30: (4, 4)}), ('place', 30))
        for counts in [(3, 6), (6, 3)]:
            self.assertEqual(links.decide({30: counts}), ('sparse', None))
        self.assertEqual(links.decide({30: (45, 44), 90: (1, 1)}), ('conflict', None))
        self.assertEqual(self.report['trials']['2'], dict(correct=3959, incorrect=4))
        self.assertEqual(self.report['trials']['3'], dict(correct=3792, incorrect=1))
        self.assertEqual(self.report['trials']['4'], dict(correct=3702))
        self.assertEqual(self.report['trials']['5'], dict(correct=3634))
        self.assertEqual(len(self.report['counterexamples']), 5)
        for trial in self.report['counterexamples']:
            addr, off = trial['start'], trial['offset']
            options = self.choices[addr][off]
            self.assertEqual(links.decide(options, trial['minimum']), ('place', trial['predicted']))
            self.assertEqual(links.decide(options), ('sparse', None))
            self.assertEqual(links.word(self.raw[addr], addr, off), trial['actual'])
            self.assertNotEqual(trial['predicted'], trial['actual'])

    def test_one_wrong_peer_blocks_even_a_large_majority(self):
        for kind in (4, 9):
            start, field, name = next((a, f, n) for a in self.starts for f, n in links.symbols(self.pool[a])
                                      if f['kind'] == kind and links.decide(self.choices[a][f['offset']])[1])
            row = self.pool[start]
            k = links.key(row, field, name)
            other, off = next((a, pos) for a, pos in self.sites[k] if links.independent(row, self.pool[a]))
            raw = self.raw.copy()
            corrupted = bytearray(raw[other])
            corrupted[off] ^= 8
            raw[other] = corrupted
            options = links.candidates(row, self.pool, self.sites, raw)
            self.assertEqual(links.decide(options[field['offset']]), ('conflict', None))
            foreign = dict(row, parent=-1)
            self.assertEqual(k == links.key(foreign, field, name), kind == 9)

    def test_dynamic_bindings_and_direct_boundaries(self):
        dyn = {s: (k, val, sym) for s, k, val, sym in self.image.relocations()}
        counts = Counter()
        for start in self.starts:
            for f, name in links.symbols(self.pool[start]):
                dest = links.decide(self.choices[start][f['offset']])[1]
                if dest is None:
                    continue
                role, callee = links.resolve(self.image, dyn, f['kind'], dest, name)
                counts[role] += 1
                if role == 'external':
                    self.assertEqual((name, callee), ('memcpy', 7))
                    with self.assertRaisesRegex(ValueError, 'external name'):
                        links.resolve(self.image, dyn, 9, dest, 'memmove')
                else:
                    self.assertEqual(self.image.exact_fde(callee)[0], callee)
                    if role == 'direct':
                        self.assertEqual(dest, callee)
                    else:
                        self.assertEqual(dyn[dest], (8, callee, 0))
                if f['kind'] == 9:
                    with self.assertRaisesRegex(ValueError, 'GOT slot'):
                        links.resolve(self.image, dyn, 9, dest+1, name)
        self.assertEqual(counts, dict(direct=2214, external=58, relative=421))

    def test_every_shift_is_rejected_and_original_bytes_recovered(self):
        shifted = 0
        for r in self.rows:
            a, size, pos = r['start'], r['end']-r['start'], r['source_offset']
            blob = bytearray(self.archive[pos:pos+size])
            masks = r['relocations']
            self.assertEqual(data.sha(blob), r['source_body_sha256'])
            self.assertEqual(links.compare(blob, self.raw[a], masks), r['after'])
            self.assertEqual(self.image.exact_fde(a), (a, r['end']))
            for field in self.pool[a]['relocations']:
                off = field['offset']
                if field in masks:
                    self.assertEqual(blob[off:off+4], bytes(4))
                    continue
                dest = links.decide(self.choices[a][off])[1]
                self.assertEqual(dest, links.word(blob, a, off))
                changed = bytearray(blob)
                struct.pack_into('<i', changed, off, dest+8-a-off-4)
                self.assertFalse(links.compare(changed, self.raw[a], masks)['relocation_qualified'])
                blob[off:off+4] = bytes(4)
                shifted += 1
            self.assertEqual(bytes(blob), self.rust[a])
            self.assertEqual(data.sha(blob), r['prior_sha256'])
            blob[0] ^= 1
            self.assertFalse(links.compare(blob, self.raw[a], self.pool[a]['relocations'])['relocation_qualified'])
        self.assertEqual(shifted, 2693)

    def test_historical_registry_record_and_reuse_label(self):
        windows = links.historical_windows()
        index = {w['start']: w for w in windows if w['target'] == 'node115'}
        path = str(HERE.relative_to(ROOT)/'comparison.json')
        prior = str(data.ALT.relative_to(ROOT)/'bodies.bin')
        selected = set()
        for a in self.pool:
            w = index.get(a)
            while w:
                if w['evidence'] == path:
                    selected.add(a)
                w = w.get('prior_candidate')
        self.assertEqual(selected, set(self.starts))
        for i, row in enumerate(self.rows):
            w = index[row['start']]
            while w['evidence'] != path:
                w = w['prior_candidate']
            self.assertEqual(w['relocations'], dict(path=path, pointer=['records', i, 'relocations']))
            old = w['prior_candidate']
            self.assertEqual(old['source']['path'], prior)
            self.assertEqual(old['relocations']['pointer'], ['records', row['compiler_record'], 'relocations'])
            self.assertEqual(old['source']['body_sha256'], row['prior_sha256'])
            self.assertEqual(w['source']['body_sha256'], row['source_body_sha256'])
            for key in ('id', 'component', 'target', 'start', 'end', 'source_kind', 'target_body_sha256'):
                self.assertEqual(w[key], old[key])
            self.assertEqual(w['component'], 'action-wire')
            self.assertNotIn('dependency', w)


if __name__ == '__main__':
    unittest.main()
