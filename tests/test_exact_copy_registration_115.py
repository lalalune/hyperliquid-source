"""RE-001 #11355: registered copies of matched node 115 functions, rechecked against the captured bytes."""
import hashlib
import json
import re
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import search  # noqa: E402

# Copies replaced by packets whose own checks require their registry rows to equal
# their records exactly, so those rows hold no prior_candidate archive.
REPLACED = {'node115-xcopy-5bd06a0': 'RE-002-i11389-revm-foldhash-journal',
            'node115-xcopy-4494a20': 'RE-002-node115-trading-state-encoders'}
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

    def test_registry_matches_records(self):
        registry = search.load_registry(ROOT)
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore  # owners the copies were registered with (moved-windows.tsv)
        node = [w for w in restore(registry['windows']) if w['target'] == 'node115']
        current = {w['id']: w for w in registry['windows'] if w['target'] == 'node115'}
        prefixes = tuple(search.PREFIX.values())
        # RE-001-node115-i11355-a registered three further copies with this id
        # prefix; its own candidates.json and evidence.json hold their records.
        other = 'research/work-items/RE-001-node115-i11355-a/'
        separate = {w['id'] for w in node if w['id'].startswith(prefixes) and w['evidence'].startswith(other)}
        self.assertEqual(separate, {w['id'] for w in json.loads((ROOT / other / 'candidates.json').read_text())['windows']})
        active = [w for w in node if w['id'].startswith(prefixes) and w['id'] not in separate]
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
        for group in GROUPS:
            path = PACKET / f'{group}.json'
            rel = path.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][rel], hashlib.sha256(path.read_bytes()).hexdigest())
            records = json.loads(path.read_text())['records']
            expected = {search.PREFIX[group] + format(r['start'], 'x') for r in records}
            self.assertEqual(len(expected), len(records))
            mine = {i for i in by_id if i.startswith(search.PREFIX[group])}
            self.assertEqual(mine, expected - archived.keys() - REPLACED.keys())
            for i, r in enumerate(records):
                ident = search.PREFIX[group] + format(r['start'], 'x')
                if ident in REPLACED:
                    owner, = [w for w in node if w['start'] == r['start']]
                    self.assertNotIn(ident, archived)
                    self.assertTrue(owner['evidence'].startswith(f'research/work-items/{REPLACED[ident]}/'))
                    for field in ('start', 'end', 'target_body_sha256'):
                        self.assertEqual(owner[field], r[field], ident)
                    continue
                w = by_id[ident] if ident in by_id else archived[ident]
                now = current.get(ident)
                if ident in by_id and now is not None and now['component'] == r['component'] \
                        and now.get('dependency') == r.get('dependency'):
                    w = now
                if ident == 'node115-dcopy-3c6f090':
                    self.check_bridge_refresh(registry, w, r)
                    continue
                for key in ('start', 'end', 'component', 'target_body_sha256', 'source'):
                    self.assertEqual(w[key], r[key], w['id'])
                self.assertEqual(w.get('dependency'), r.get('dependency'))
                self.assertEqual(w['relocations'], {'path': rel, 'pointer': ['records', i, 'relocations']})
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
