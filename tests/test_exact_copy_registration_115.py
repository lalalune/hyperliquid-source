"""RE-001 #11355: registered copies of matched node 115 functions, rechecked against the captured bytes."""
import copy
import hashlib
import json
import re
import runpy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools'), str(ROOT / 'tests')]
import search  # noqa: E402
from packet_files import replaced  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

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
        # A copy that another packet refreshed in place stays live, whether or not the search still lists it in this group.
        self.assertEqual(search.settled(old, [], kept={10: None})[0], old[0])

    def test_a_rerun_leaves_refreshed_records(self):
        # The row that another packet archived names the filled body, so a rerun must not reset the record to the compiled one.
        row = dict(start=10, end=20, source={'path': 'filled'}, compiled_source={'path': 'compiled'}, filled_fields=[1])
        rows = [dict(row)]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(search, 'HERE', Path(tmp)):
            search.fill('strict', rows, None, kept={10: None})
        self.assertEqual(rows, [row])

    def test_a_refreshed_record_outlives_its_compiled_body(self):
        # No rerun updates such a record, so --check must accept that the packet which compiled its body rebuilds the file.
        doc = json.loads((PACKET / 'strict.json').read_text())
        kept = search.refreshed('strict')
        first = [r for r in doc['records'] if r['start'] in search.FROZEN]
        rows = [r for r in search.live(doc['records']) if r['start'] not in search.FROZEN]
        for refreshed, filled in ((True, False), (True, True), (False, False)):
            row = copy.deepcopy(next(r for r in rows if (r['start'] in kept, 'filled_fields' in r) == (refreshed, filled)))
            row['compiled_source' if filled else 'source']['body_sha256'] = '0' * 64
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(search, 'HERE', Path(tmp)):
                table = {**doc, 'records': [*first, row], 'summary': search.totals([*first, row])}
                (Path(tmp) / 'strict.json').write_text(json.dumps(table, sort_keys=True))
                if refreshed:
                    self.assertEqual(search.check('strict')[0], len(first) + 1)
                    # What is left of the record is still compared.
                    row['raw_equal_bytes'] += filled
                    row['end'] += not filled
                    (Path(tmp) / 'strict.json').write_text(json.dumps(table, sort_keys=True))
                with self.assertRaises(AssertionError):
                    search.check('strict')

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
            kept = search.refreshed(group)
            for r in search.live(json.loads((PACKET / f'{group}.json').read_text())['records']):
                # No rerun updates the record of a copy that another packet refreshed in place; there the window has the owner.
                w = kept.get(r['start'], r)
                if r['start'] in moves and r['owner_rule'] not in ('own-name', 'reviewed'):
                    self.assertEqual((w['component'], w.get('dependency')), moves[r['start']], hex(r['start']))

    def test_a_copy_that_changed_group_is_not_free(self):
        # --fill used to count the windows of the other group as its own, and registered such a copy a second time.
        shards = {g: json.loads((ROOT / search.SHARDS[g]).read_text())['windows'] for g in GROUPS}
        for group in GROUPS:
            free = search.taken_by_others({w['id'] for w in shards[group]})
            for g, windows in shards.items():
                self.assertEqual({free(w) for w in windows}, {g == group}, (group, g))

    def test_registry_matches_records(self):
        registry = search.load_registry(ROOT)
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore  # owners the copies were registered with (moved-windows.tsv)
        node = [w for w in restore(registry['windows']) if w['target'] == 'node115']
        current = {w['id']: w for w in registry['windows'] if w['target'] == 'node115'}
        # Copies whose type RE-002-i11389 read from their own vtables, with that packet's label.
        retyped = runpy.run_path(str(ROOT / 'research/work-items/RE-002-i11389-anyhow-errorvtable-types/relabel.py'))['wanted']()
        prefixes = tuple(search.PREFIX.values())
        sources, image = search.Sources(), search.Image()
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
        uncovered = search.taken_by_others(own=())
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
                    # Another packet has the function, or the other group here; the record keeps its index for the row that packet
                    # archived. settled() sets the mark for every function the search no longer lists, so look for that window.
                    self.assertNotIn(ident, search.own_ids())
                    self.assertFalse(uncovered(r), f'{ident} is marked replaced, but no window covers the function')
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
                    self.check_refreshed(registry, w, r, rel, i, sources, image)
                    continue
                # A raw placement may retain this packet's evidence pointer and
                # archive just the original source and masks. Verify both bodies.
                prior = replaced(w) or {}
                if 'relocations' not in w and (prior.get('relocations') or {}).get('path') == rel:
                    source = w['source']['path']
                    self.assertEqual(registry['evidence_sha256'][source], hashlib.sha256((ROOT / source).read_bytes()).hexdigest())
                    self.assertEqual(sources.body(w), image.read(w['start'], w['end'] - w['start']), ident)
                    self.assertEqual(sources.body(w), sources.body(prior), ident)
                    w = {**w, 'source': prior['source'], 'relocations': prior['relocations']}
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

    def check_refreshed(self, registry, window, record, rel, index, sources, image):
        # Another packet linked its own body for this copy in place (search.refreshed keeps it). It must cover the same
        # function for the same owner, from pinned evidence. A relocation packet may leave fields open: only fields that
        # are open in the copy too, with every other byte equal to the target and no equal byte lost.
        ident = window['id']
        for field in ('start', 'end', 'component', 'target_body_sha256'):
            self.assertEqual(window[field], record[field], ident)
        self.assertEqual(window.get('dependency'), record.get('dependency'), ident)
        self.assertFalse(window['evidence'].startswith(search.REL + '/'), ident)
        self.assertFalse(window['source']['path'].startswith(search.REL + '/'), ident)
        open_fields = window.get('relocations')
        for name in {window['source']['path'], window['evidence'], open_fields['path'] if open_fields else window['evidence']}:
            self.assertEqual(registry['evidence_sha256'][name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), name)
        body, target = sources.body(window), image.read(window['start'], window['end'] - window['start'])
        self.assertEqual(hashlib.sha256(target).hexdigest(), window['target_body_sha256'], ident)
        rows = sources.relocations(window)
        self.assertLessEqual({x['offset'] for x in rows}, {x['offset'] for x in record['relocations']}, ident)
        result = search.compare(body, target, rows)
        self.assertTrue(result['relocation_qualified'], ident)
        self.assertGreaterEqual(result['raw_equal_bytes'], record['raw_equal_bytes'], ident)
        # The copy it archived still finds its relocations and its body where it named them.
        prior = replaced(window) or {}
        if prior.get('evidence') == rel:
            self.assertEqual(prior['relocations'], {'path': rel, 'pointer': ['records', index, 'relocations']}, ident)
            self.assertEqual(hashlib.sha256(sources.body(prior)).hexdigest(), prior['source']['body_sha256'], ident)

    def check_bridge_refresh(self, registry, window, record):
        # The Bridge2 probe replaced this entry in place. Prove it compiled
        # the same 219 bytes and still calls the target collect_seq function.
        packet = 'research/work-items/RE-001-i3917-bridge-dispatcher-helpers/'
        self.assertEqual(window['component'], 'bridge')
        self.assertNotIn('dependency', window)
        self.assertEqual((window['start'], window['end']), (0x3c6f090, 0x3c6f16b))
        for field in ('start', 'end', 'target_body_sha256'):
            self.assertEqual(window[field], record[field])
        # RE-011-i3917-bridge-relocations-final filled the call; the row it replaced must be the one of the probe.
        window = ReplacedRows(ROOT, registry).pinned(window, lambda w: w['source']['path'] == packet + 'bodies.bin')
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
