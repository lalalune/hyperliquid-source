"""Wave-20 consolidation (RE-001) of twelve node #115 census packets into research/byte-windows.json.

Recomputes the priority-ordered merge, checks the registry and records.json agree with it,
that every skip is a recorded identical-extent duplicate, the MANIFEST, and that injecting a
skipped duplicate back into the registry is rejected as a double count.
"""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-wave20-consolidation'


def load():
    spec = importlib.util.spec_from_file_location('w20_consolidate', PACKET / 'consolidate.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20Consolidation115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.registry = load().load_registry(ROOT)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_verify_passes(self):
        self.mod.main(['--verify'])

    def test_placement_keeps_unlinked_evidence_and_rejects_bad_digests(self):
        merged = self.mod.plan(self.registry)[1]
        original = {w['id']: w for w in merged}
        promoted = [w for w in self.registry['windows'] if w['id'] in original and 'prior_candidate' in w]
        path = 'research/work-items/RE-002-node115-collections-peer-relocations/previous.json'
        for kind, count, size in [('Rust Tokio task methods', 33, 7387),
                                  ('Rust Tokio task cells', 25, 8843),
                                  ('Rust Tokio runtime cores', 12, 2048),
                                  ('Rust JSON content methods', 2, 391),
                                  ('Rust Tokio task results', 7, 2548),
                                  ('Rust JSON variant ends', 17, 7031),
                                  ('Rust JSON parser terminators', 2, 435),
                                  ('Rust Tokio task bindings', 4, 1356),
                                  ('Rust Tokio owned tasks', 10, 4010),
                                  ('Rust Tokio paired tasks', 6, 2370),
                                  ('Rust JSON position errors', 1, 85),
                                  ('Rust Tokio channel cleanup', 4, 685),
                                  ('Rust Tokio channel guards', 5, 759),
                                  ('Rust JSON container lookahead', 2, 658),
                                  ('Rust JSON primitive visitors', 5, 1884),
                                  ('Rust JSON string visitors', 1, 352)]:
            placed = [r for r in promoted if r['source_kind'] == kind]
            self.assertEqual((len(placed), sum(r['end'] - r['start'] for r in placed)), (count, size))
            for w in placed:
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                self.assertIsNone(w['relocations'])
        # Recover the intermediate rows before checking the original peer proof.
        promoted = [w['prior_candidate'] if 'prior_candidate' in w['prior_candidate'] else w for w in promoted]
        dispatch = 'research/work-items/RE-001-node115-l1map-dispatch-references/previous.json'
        serde = 'research/work-items/RE-002-node115-deps-wave-serde/previous.json'
        for archive, count, size in [(path, 1245, 299808), (dispatch, 45, 16688), (serde, 1995, 772615)]:
            peers = [w for w in promoted if w['prior_candidate'].get('path') == archive]
            self.assertEqual((len(peers), sum(w['end'] - w['start'] for w in peers)), (count, size))
            archived = json.loads((ROOT / archive).read_bytes())
            for w in peers:
                i, = w['prior_candidate']['pointer']
                self.assertEqual(archived[i], original[w['id']])
                self.assertEqual(w['target_body_sha256'] == w['source']['body_sha256'], w['relocations'] is None)
                if archive == dispatch:
                    self.assertNotIn('dependency', w)
                    self.assertIsNotNone(w['relocations'])
            promoted = [w for w in promoted if w['prior_candidate'].get('path') != archive]
        self.assertEqual((len(promoted), sum(w['end'] - w['start'] for w in promoted)), (4077, 1171611))
        splits = [r for r in promoted if r['source_kind'] == 'Rust BTreeMap recursive insertions']
        self.assertCountEqual([(r['start'], r['end'] - r['start']) for r in splits],
                              [(0x1CA8E10, 2842), (0x4C7E0D0, 2842)])
        self.assertTrue(all(r['dependency'] == 'rust-alloc' and 'insert_recursing' in r['label']
                            for r in splits))
        aborts = [r for r in promoted if r['source_kind'] == 'Rust Tokio abort callback']
        self.assertEqual(len(aborts), 51)
        self.assertTrue(all(r['end'] - r['start'] == 58 for r in aborts))
        tracking = [r for r in promoted if r['source_kind'] == 'Rust 1.95.0 BTree removal tracking']
        self.assertEqual({(r['start'], r['end'] - r['start']) for r in tracking},
                         {(0x1d5c850, 730), (0x4d2fb90, 730), (0x4d30420, 730)})
        for row in promoted:
            prior = row.copy()
            prior.update(prior.pop('prior_candidate'))
            self.assertEqual(prior, original[row['id']])
            self.assertEqual(row['source']['body_sha256'], row['target_body_sha256'])
            self.assertNotEqual(prior['source']['body_sha256'], row['target_body_sha256'])
        nested = [r for r in promoted if r['source_kind'] == 'Rust 1.95.0 nested map drop glue']
        self.assertEqual((len(nested), sum(r['end'] - r['start'] for r in nested)), (45, 7343))
        json_rows = [r for r in promoted if r['id'].startswith('node115-w20-serde-json-')]
        self.assertEqual((len(json_rows), sum(r['end'] - r['start'] for r in json_rows)), (72, 30374))
        self.assertTrue(all(r['dependency'] == 'vendored-crates' for r in json_rows))
        entries = [r for r in promoted if r['id'].startswith('node115-w20-fp-base-node-forks-')]
        self.assertEqual((len(entries), sum(r['end'] - r['start'] for r in entries)), (6, 751))
        self.assertTrue(all('dependency' not in r for r in entries))
        messagepack = [r for r in promoted if r['id'].startswith('node115-w20-rmp-serde-a-')]
        encoders = [r for r in messagepack if r['label'].startswith('rmp (0.8.14) ')]
        serializers = [r for r in messagepack if r['label'].startswith('rmp-serde (1.3.0) ')]
        self.assertEqual((len(serializers), sum(r['end'] - r['start'] for r in serializers)), (39, 10494))
        self.assertEqual((len(encoders), sum(r['end'] - r['start'] for r in encoders)), (33, 19163))
        visitors = [r for r in messagepack if r['label'].startswith('serde_core (1.0.229) ')]
        self.assertEqual((len(visitors), sum(r['end'] - r['start'] for r in visitors)), (71, 8156))
        encoder = original[encoders[0]['id']]
        saved = encoder['source']['body_sha256']
        encoder['source']['body_sha256'] = '0' * 64
        with self.assertRaises(AssertionError):
            self.mod.apply_placements(copy.deepcopy(merged), {})
        encoder['source']['body_sha256'] = saved
        first = original[promoted[0]['id']]
        for field in (first, first['source']):
            key = 'target_body_sha256' if field is first else 'body_sha256'
            saved = field[key]
            field[key] = '0' * 64
            with self.assertRaises(AssertionError):
                self.mod.apply_placements(copy.deepcopy(merged), {})
            field[key] = saved

    def test_totals_and_skips(self):
        t = self.records['totals']
        self.assertEqual((t['merged_windows'], t['merged_bytes']), (8489, 2745892))
        self.assertEqual((t['skipped_windows'], t['skipped_bytes']), (839, 311717))
        self.assertEqual({r['reason'] for r in self.records['skipped']}, {'identical-extent'})
        self.assertTrue(all(r['blocking_source'] != 'pre-wave20-registry' for r in self.records['skipped']))
        w20 = [w for w in self.registry['windows'] if w['id'].startswith('node115-w20-')]
        self.assertEqual(len(w20), 8489)
        self.assertEqual(sum(w['end'] - w['start'] for w in w20), 2745892)
        registered = {w['id'] for w in w20}
        self.assertFalse(registered & {r['id'] for r in self.records['skipped']})

    def test_skipped_duplicates_match_kept_copy(self):
        windows = {}
        for p in self.records['per_packet']:
            for w in json.loads((ROOT / p['packet'] / 'windows.json').read_text())['windows']:
                windows[w['id']] = w
        for r in self.records['skipped']:
            a, b = windows[r['id']], windows[r['blocking_window']]
            self.assertEqual((a['start'], a['end'], a['target_body_sha256'], a.get('dependency'), a['component']),
                             (b['start'], b['end'], b['target_body_sha256'], b.get('dependency'), b['component']))

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_reinjected_duplicate_is_rejected(self):
        skipped = self.records['skipped'][0]
        packet = next(p['packet'] for p in self.records['per_packet'] if p['bucket'] == skipped['bucket'])
        window = next(w for w in json.loads((ROOT / packet / 'windows.json').read_text())['windows']
                      if w['id'] == skipped['id'])
        registry = copy.deepcopy(self.registry)
        registry['windows'].append(window)
        merged = sorted((w['start'], w['end']) for w in registry['windows'] if w['target'] == 'node115')
        self.assertTrue(any(b > c for (_, b), (c, _) in zip(merged, merged[1:])))


if __name__ == '__main__':
    unittest.main()
