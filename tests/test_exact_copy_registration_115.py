"""RE-001 #11355: registered copies of matched node 115 functions, rechecked against the captured bytes."""
import hashlib
import json
import re
import runpy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import search  # noqa: E402

GROUPS = [g for g in ('strict', 'differing') if (PACKET / f'{g}.json').exists()]


class ExactCopyRegistration115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        # check() recomputes referents, equivalence, digests and byte counts, with negative controls.
        for group in GROUPS:
            records, controls = search.check(group)
            self.assertGreater(records, 0)
            self.assertGreaterEqual(controls, records)

    def test_a_rerun_moves_no_record(self):
        old = [dict(start=s, run=1) for s in (10, 20, 30)]
        rows = search.settled(old, [dict(start=s, run=2) for s in (40, 30, 10)], kept={10: None})
        self.assertEqual([(r['start'], r['run'], 'replaced' in r) for r in rows],
                         [(10, 1, False), (20, 1, True), (30, 2, False), (40, 2, False)])
        self.assertEqual([r['start'] for r in search.live(rows)], [10, 30, 40])
        # A function that no other packet covers any more takes its index back.
        self.assertEqual(search.settled(rows, [dict(start=20, run=3)])[1], dict(start=20, run=3))

    def test_a_rerun_keeps_recorded_moves(self):
        # The hourly --register used to give reviewed copies the owner of their source window again.
        import owners
        moves = owners.recorded_moves()
        self.assertEqual(moves[0x154f790], ('foundation', None))
        job = owners.Owners.__new__(owners.Owners)
        job.moves = moves
        job.placed_by_rule = lambda r: ('transport', None, 'inherited', '')
        self.assertEqual(job.place({'start': 0x154f790})[:3], ('foundation', None, 'recorded-move'))
        self.assertEqual(job.place({'start': 0x10})[:3], ('transport', None, 'inherited'))
        job.placed_by_rule = lambda r: ('constants', None, 'own-name', '')
        self.assertEqual(job.place({'start': 0x154f790})[2], 'own-name')
        # Every live record already has the owner that a rerun must keep.
        for group in GROUPS:
            for r in search.live(json.loads((PACKET / f'{group}.json').read_text())['records']):
                if r['start'] in moves and r['owner_rule'] not in ('own-name', 'reviewed'):
                    self.assertEqual((r['component'], r.get('dependency')), moves[r['start']], hex(r['start']))

    def test_registry_matches_records(self):
        registry = search.load_registry(ROOT)
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore  # owners the copies were registered with (moved-windows.tsv)
        node = [w for w in restore(registry['windows']) if w['target'] == 'node115']
        current = {w['id']: w for w in registry['windows'] if w['target'] == 'node115'}
        # Copies whose type RE-002-i11389 read from their own vtables, with that packet's label.
        retyped = runpy.run_path(str(ROOT / 'research/work-items/RE-002-i11389-anyhow-errorvtable-types/relabel.py'))['wanted']()
        prefixes = tuple(search.PREFIX.values())
        active = [w for w in node if w['id'].startswith(prefixes)]
        by_id = {w['id']: w for w in active}
        self.assertEqual(len(active), len(by_id))
        # A fresh copy search no longer lists a prior candidate once the
        # function has its own placement. Its retained span and digest must
        # still agree with the owner, and it cannot also be a live copy.
        archived = {}
        for w in node:
            prior = w.get('prior_candidate') or {}
            key = prior.get('id', '')
            if key.startswith(prefixes) and key != w['id']:
                self.assertNotIn(key, by_id)
                self.assertNotIn(key, archived)
                self.assertEqual(key.rsplit('-', 1)[1], format(w['start'], 'x'))
                if not {'start', 'end', 'target_body_sha256'} & prior.keys():
                    prior = self.derived_span(node, w, prior)
                for field in ('start', 'end', 'target_body_sha256'):
                    self.assertEqual(prior[field], w[field], key)
                archived[key] = prior
        # Another packet may use the id prefix for copies it registered itself, with its own evidence.
        for ident in by_id.keys() - search.own_ids():
            self.assertFalse(by_id[ident]['evidence'].startswith(search.REL + '/'), ident)
        for group in GROUPS:
            path = PACKET / f'{group}.json'
            rel = path.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][rel], hashlib.sha256(path.read_bytes()).hexdigest())
            records = json.loads(path.read_text())['records']
            expected = {search.PREFIX[group] + format(r['start'], 'x') for r in search.live(records)}
            self.assertEqual(len(expected), len(search.live(records)))
            mine = {i for i in by_id if i.startswith(search.PREFIX[group]) and i in search.own_ids()}
            self.assertEqual(mine, expected - archived.keys())
            for i, r in enumerate(records):
                ident = search.PREFIX[group] + format(r['start'], 'x')
                if r.get('replaced'):
                    # Another packet has the function; the record keeps its index for the row that packet archived.
                    self.assertNotIn(ident, search.own_ids())
                    ref = archived.get(ident, {}).get('relocations')
                    if isinstance(ref, dict) and ref['path'] == rel:
                        self.assertEqual(ref['pointer'], ['records', i, 'relocations'], ident)
                    continue
                w = by_id[ident] if ident in by_id else archived[ident]
                now = current.get(ident)
                if ident in by_id and now is not None and now['component'] == r['component'] \
                        and now.get('dependency') == r.get('dependency'):
                    w = now
                if ident == 'node115-dcopy-3c6f090':
                    self.check_bridge_refresh(registry, w, r)
                    continue
                if ident in by_id and w['evidence'] != rel:
                    self.check_refreshed(registry, w, r)
                    continue
                for key in ('start', 'end', 'component', 'target_body_sha256', 'source'):
                    self.assertEqual(w[key], r[key], w['id'])
                self.assertEqual(w.get('dependency'), r.get('dependency'))
                self.assertEqual(w['relocations'], {'path': rel, 'pointer': ['records', i, 'relocations']})
                if ident in retyped:
                    self.assertEqual(w['label'], retyped[ident])
                    self.assertIn(f"Same compiled body as {r['twin']} ({r['twin_start']:#x})", w['label'])
                    self.assertEqual([[o, y] for o, _, y in r['differing_fields']],
                                     [[7, int(re.search(r'dyn Error vtable (0x[0-9a-f]+)', w['label'])[1], 16)]])
                    continue
                self.assertEqual(w['label'], search.label(r, group))
        spans = sorted((w['start'], w['end'], w['id']) for w in node)
        for a, b in zip(spans, spans[1:]):
            if any(x[2].startswith(tuple(search.PREFIX.values())) for x in (a, b)):
                self.assertLessEqual(a[1], b[0], (a[2], b[2]))

    def derived_span(self, node, window, prior):
        # RE-011-node115-evm-rescue-replacements archived the copies it replaced
        # with id, owner and label only. A copy reuses its source window's compiled
        # body, so its extent starts at the id's address and has that body's length;
        # both digests then hash the same target bytes.
        source, = re.findall(r'^same compiled body as (\S+) \(0x[0-9a-f]+\)', prior['label'])
        body, = [w for w in node if w['id'] == source]
        start = int(prior['id'].rsplit('-', 1)[1], 16)
        end = start + body['end'] - body['start']
        self.assertEqual((start, end), (window['start'], window['end']), prior['id'])
        return {**prior, 'start': start, 'end': end, 'target_body_sha256': window['target_body_sha256']}

    def check_refreshed(self, registry, window, record):
        # Another packet placed its own body for this copy in place (search.refreshed keeps it). It must cover the same
        # function for the same owner, from pinned evidence, and equal the target in every byte outside the fields it
        # still lists as relocations. A body with such fields starts from this record and must improve on it.
        ident = window['id']
        for field in ('start', 'end', 'component', 'target_body_sha256'):
            self.assertEqual(window[field], record[field], ident)
        self.assertEqual(window.get('dependency'), record.get('dependency'), ident)
        self.assertFalse(window['evidence'].startswith(search.REL + '/'), ident)
        self.assertFalse(window['source']['path'].startswith(search.REL + '/'), ident)
        for name in {window['source']['path'], window['evidence']}:
            self.assertEqual(registry['evidence_sha256'][name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), name)
        source = window['source']
        body = (ROOT / source['path']).read_bytes()[source['offset']:source['offset'] + source['length']]
        self.assertEqual(len(body), window['end'] - window['start'], ident)
        self.assertEqual(hashlib.sha256(body).hexdigest(), source['body_sha256'], ident)
        ref = window.get('relocations')
        if ref is None:
            self.assertEqual(source['body_sha256'], window['target_body_sha256'], ident)
            return
        self.assertEqual(ref['path'], window['evidence'], ident)
        rows = json.loads((ROOT / ref['path']).read_text())
        for key in ref['pointer']:
            rows = rows[key]
        target = search.Image().read(window['start'], len(body))
        self.assertEqual(hashlib.sha256(target).hexdigest(), window['target_body_sha256'], ident)
        got = search.compare(body, target, rows)
        self.assertTrue(got['relocation_qualified'], ident)
        self.assertGreater(got['raw_equal_bytes'], record['raw_equal_bytes'], ident)
        self.assertEqual(window['prior_candidate']['source'], record['source'], ident)
        # Control: with one listed field missing, the body no longer qualifies.
        left = [x for x in rows if body[x['offset']:x['offset'] + 4] != target[x['offset']:x['offset'] + 4]]
        self.assertFalse(search.compare(body, target, [x for x in rows if x != left[0]])['relocation_qualified'], ident)

    def check_bridge_refresh(self, registry, window, record):
        # The Bridge2 probe replaced this entry in place. Prove it compiled
        # the same 219 bytes and still calls the target collect_seq function.
        packet = 'research/work-items/RE-001-i3917-bridge-dispatcher-helpers/'
        self.assertEqual(window['component'], 'bridge')
        self.assertNotIn('dependency', window)
        self.assertEqual((window['start'], window['end']), (0x3c6f090, 0x3c6f16b))
        for field in ('start', 'end', 'target_body_sha256'):
            self.assertEqual(window[field], record[field])
        self.assertEqual(window['source']['path'], packet + 'bodies.bin')
        self.assertEqual(window['evidence'], packet + 'records.json')
        self.assertEqual(window['relocations'], {'path': window['evidence'], 'pointer': ['function', 'relocations']})
        for name in (window['source']['path'], window['evidence']):
            self.assertEqual(registry['evidence_sha256'][name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest())
        sources = search.Sources()
        body = sources.body(window)
        self.assertEqual(body, sources.body({**record, 'id': window['id']}))
        self.assertEqual(len(body), 219)
        reloc, = sources.relocations(window)
        self.assertEqual((reloc['offset'], reloc['width'], reloc['kind'], reloc['addend']), (206, 4, 4, -4))
        self.assertIn('11collect_seq', reloc['symbol'])
        image = search.Image()
        self.assertEqual(image.frames[window['start']], window['end'])
        target = image.read(window['start'], 219)
        self.assertEqual(hashlib.sha256(target).hexdigest(), window['target_body_sha256'])
        self.assertEqual(body[:206] + body[210:], target[:206] + target[210:])
        self.assertEqual(target[205], 0xe8)
        self.assertEqual(window['start'] + 210 + int.from_bytes(target[206:210], 'little', signed=True), 0x4193a90)


if __name__ == '__main__':
    unittest.main()
