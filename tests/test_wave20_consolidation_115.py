"""Wave-20 consolidation (RE-001) of twelve node #115 census packets into research/byte-windows.json.

Recomputes the priority-ordered merge, checks the registry and records.json agree with it,
that every skip is a recorded identical-extent duplicate, the MANIFEST, and that injecting a
skipped duplicate back into the registry is rejected as a double count.
"""
import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-wave20-consolidation'
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered, kept  # noqa: E402


def load():
    spec = importlib.util.spec_from_file_location('w20_consolidate', PACKET / 'consolidate.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20Consolidation115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.registry = cls.mod.byte_progress.load_registry(ROOT)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_shard_updates_preflight_and_preserve_other_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            folder = root / 'research/byte-windows'
            folder.mkdir(parents=True)
            a, b = folder / 'a.json', folder / 'b.json'
            path = folder.with_suffix('.json')
            baseline = {'id': 'other'}
            first = dict(id=self.mod.W20_PREFIX + 'a', target='node115', start=1, end=4,
                         target_body_sha256='1' * 64)
            last = dict(first, id=self.mod.W20_PREFIX + 'b', start=6, end=9)
            a.write_text(json.dumps(dict(schema_version=1, windows=[baseline, first])))
            b.write_text(json.dumps(dict(schema_version=1, windows=[{'id': 'untouched'}]), indent=2))
            index = dict(schema_version=1, shards=[str(p.relative_to(root)) for p in (a, b)],
                         windows=[last, {'id': 'inline'}], evidence_sha256={'old': 'pin'})
            path.write_text(json.dumps(index))
            saved = [p.read_bytes() for p in (a, b, path)]
            merged = [dict(last, label='last'), dict(first, label='first')]
            for rows in ([], [first], [last, last], [dict(last, end=10)],
                         [dict(last, target_body_sha256='2' * 64)]):
                with self.assertRaises(ValueError):
                    self.mod.apply_sharded(root, dict(index, windows=rows), merged, {})
                self.assertEqual([p.read_bytes() for p in (a, b, path)], saved)
            self.mod.apply_sharded(root, index, merged, {'new': 'digest'})
            self.assertEqual(b.read_bytes(), saved[1])
            loaded = self.mod.byte_progress.load_registry(root)
            self.assertEqual(loaded['windows'], [baseline, merged[1], {'id': 'untouched'},
                                                  merged[0], {'id': 'inline'}])
            self.assertEqual(loaded['evidence_sha256'], {'old': 'pin', 'new': 'digest'})

    def test_serde_references_preserve_all_active_inputs(self):
        original = self.mod.plan(self.registry)[1]
        peers, _ = self.mod.serde_references(original, {})
        # Sorted complete records from 6a3d52584b, including all 23 active
        # #3929 rows and the eight prior pointers into deps-wave-serde.
        blob = json.dumps(peers, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(hashlib.sha256(blob).hexdigest(),
                         '77355dd5c61886d64e0bbb3eab066ab10d76fcfb0d801b08ec4c99a6d801e443')
        self.assertEqual(len(peers), 2010)
        # Owners as planned: RE-001-node115-function-owners moved some serde rows later (moved-windows.tsv).
        sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore
        active = {w['id']: w for w in restore(self.registry['windows'])}
        nested = []
        for uid, peer in peers.items():
            row = active[uid]
            if row == peer:
                continue
            # A later row counts only if it keeps this one and compares no worse with #115.
            self.assertTrue(kept(row, peer), uid)
            self.assertIsNotNone(peer['relocations'])
            if row.get('relocations') is None:
                self.assertEqual(row['source']['body_sha256'], peer['target_body_sha256'])
                nested.append(row)
            else:
                self.assertEqual(row['target_body_sha256'], peer['target_body_sha256'])
                self.assertIn('relocations', row['evidence'])
        # Fully placed so far. Later packets add to these.
        self.assertGreaterEqual(len(nested), 1134)
        self.assertGreaterEqual(sum(w['end']-w['start'] for w in nested), 291778)
        self.assertGreaterEqual(sum(w['id'].startswith('node115-w20-serde-json-') for w in nested), 990)
        with self.assertRaisesRegex(AssertionError, 'earlier peer operand'):
            self.mod.check_retained(b'!abcd', [dict(offset=1, width=4)], hashlib.sha256(b'?'+bytes(4)).hexdigest())

    def test_foundation_references_preserve_six_partial_rows(self):
        merged = self.mod.plan(self.registry)[1]
        self.mod.foundation_references(merged, {})
        path = 'research/work-items/RE-001-i3906-foundation-relocations/comparison.json'
        rows = {w['id']: w for w in merged if w['evidence'] == path}
        self.assertEqual(len(rows), 6)
        # Complete active #3906 records at 01575904e0, including their original input pointers.
        blob = json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(hashlib.sha256(blob).hexdigest(),
                         '73ec10cb29e313c03c99c2d745122d384cf4a81c412dc66c962be2808163f569')
        live = as_registered([w for w in self.registry['windows'] if w['id'] in rows], path.split('/')[2])
        self.assertEqual(rows, {w['id']: w for w in live})

    def test_assets_preserve_unwind_call_and_prior_candidate(self):
        merged = self.mod.plan(self.registry)[1]
        selected = {w['start']: w for w in merged if w['start'] in (0x2c579f0, 0x55ccf60, 0x55cd070)}
        self.assertEqual(len(selected), 3)
        prior = copy.deepcopy(selected)
        self.mod.asset_references(merged, {})
        live = {w['start']: w for w in as_registered(
            [w for w in self.registry['windows'] if w['start'] in selected], 'RE-004-i3908-assets-relocations')}
        for start, row in selected.items():
            self.assertEqual(row, live[start])
            self.assertEqual(row['prior_candidate'], prior[start])
            self.assertEqual(row['source']['length'], 270)
        prior[0x2c579f0]['source']['body_sha256'] = '0' * 64
        with self.assertRaises(AssertionError):
            self.mod.asset_references(list(prior.values()), {})

    def test_verify_passes(self):
        self.mod.main(['--verify'])

    def test_placement_keeps_unlinked_evidence_and_rejects_bad_digests(self):
        merged = self.mod.plan(self.registry)[1]
        original = {w['id']: w for w in merged}
        # Verify all 86c linked inputs before the upstream peer selection.
        direct = copy.deepcopy(merged)
        self.mod.apply_linked(direct, {})
        promoted = [w for w in direct if 'prior_candidate' in w]
        path = 'research/work-items/RE-002-node115-collections-peer-relocations/previous.json'
        for kind, count, size in [('Rust 1.95.0 Wave 20 sysroot generics', 179, 117261),
                                  ('Rust Tokio task methods', 33, 7387),
                                  ('Rust Tokio task cells', 25, 8843),
                                  ('Rust Tokio runtime cores', 12, 2048),
                                  ('Rust Tokio connect and scheduler cleanups', 11, 2818),
                                  ('Rust 1.95.0 Wave 20 VecDeque methods', 233, 90124),
                                  ('Rust 1.95.0 Wave 20 drift wrappers', 137, 36048),
                                  ('Rust 1.95.0 Wave 20 map and deque destructors', 174, 45241),
                                  ('Rust 1.95.0 Wave 20 cleanup layouts', 304, 37997),
                                  ('Rust 1.95.0 Wave 20 Debug methods', 21, 6792),
                                  ('Rust 1.95.0 Wave 20 map and hex methods', 28, 12221),
                                  ('Rust 1.95.0 Wave 20 owned-value cleanup and sorting', 112, 31507),
                                  ('Rust 1.95.0 Wave 20 teardown callers', 80, 19032),
                                  ('Rust 1.95.0 Wave 20 neighboring cleanup helpers', 0, 0),
                                  ('Rust 1.95.0 Wave 20 visitors and Debug references', 0, 0),
                                  ('Rust 1.95.0 Wave 20 transport cleanup callers', 0, 0),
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
                                  ('Rust JSON string visitors', 1, 352),
                                  ('Rust JSON access visitors', 214, 33009),
                                  ('Rust JSON option visitors', 18, 6291),
                                  ('Rust JSON map entry payloads', 184, 62734),
                                  ('Rust JSON map entry specializations', 110, 70200),
                                  ('Rust JSON map entry integers', 34, 13279),
                                  ('Rust JSON struct fields', 199, 40096),
                                  ('Rust JSON field adapters', 330, 18150),
                                  ('Rust JSON adjacent fields', 52, 2860),
                                  ('Rust JSON variant fields', 65, 6215),
                                  ('Rust JSON map access writers', 24, 7980),
                                  ('Rust JSON reader payloads', 11, 3063),
                                  ('Rust JSON sequence and tuple readers', 26, 14969)]:
            placed = [r for r in promoted if r['source_kind'] == kind]
            self.assertEqual((len(placed), sum(r['end'] - r['start'] for r in placed)), (count, size))
            for w in placed:
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                self.assertIsNone(w['relocations'])
        for kind, count, size in [('Rust 1.95.0 Wave 20 VecDeque methods', 204, 79135),
                                  ('Rust 1.95.0 Wave 20 drift wrappers', 123, 32306),
                                  ('Rust 1.95.0 Wave 20 map and deque destructors', 152, 40207),
                                  ('Rust 1.95.0 Wave 20 cleanup layouts', 234, 27930),
                                  ('Rust 1.95.0 Wave 20 Debug methods', 15, 4876),
                                  ('Rust 1.95.0 Wave 20 map and hex methods', 4, 1190),
                                  ('Rust 1.95.0 Wave 20 owned-value cleanup and sorting', 34, 8659),
                                  ('Rust 1.95.0 Wave 20 teardown callers', 35, 9496),
                                  ('Rust 1.95.0 Wave 20 neighboring cleanup helpers', 0, 0),
                                  ('Rust 1.95.0 Wave 20 transport cleanup callers', 0, 0),
                                  ('Rust Tokio connect and scheduler cleanups', 6, 1517)]:
            peers = [w['prior_candidate'] for w in promoted if w['source_kind'] == kind
                     and 'prior_candidate' in w['prior_candidate']]
            self.assertEqual((len(peers), sum(w['end'] - w['start'] for w in peers)), (count, size))
            self.assertTrue(all(w['prior_candidate']['path'] == path and w['relocations'] for w in peers))
        # Recover the intermediate rows before checking the original peer proof.
        promoted = [w['prior_candidate'] if 'prior_candidate' in w['prior_candidate'] else w for w in promoted]
        dispatch = 'research/work-items/RE-001-node115-l1map-dispatch-references/previous.json'
        for archive, count, size in [(path, 1245, 299808), (dispatch, 45, 16688)]:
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
        self.assertEqual((len(promoted), sum(w['end'] - w['start'] for w in promoted)), (5816, 1644182))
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
        self.assertEqual((len(json_rows), sum(r['end'] - r['start'] for r in json_rows)), (1339, 309220))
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
            for w in as_registered(json.loads((ROOT / p['packet'] / 'windows.json').read_text())['windows'], PACKET.name):
                windows[w['id']] = w
        for r in self.records['skipped']:
            a, b = windows[r['id']], windows[r['blocking_window']]
            self.assertEqual((a['start'], a['end'], a['target_body_sha256'], a.get('dependency'), a['component']),
                             (b['start'], b['end'], b['target_body_sha256'], b.get('dependency'), b['component']))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-wave20-consolidation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'consolidate.py', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_reinjected_duplicate_is_rejected(self):
        skipped = self.records['skipped'][0]
        packet = next(p['packet'] for p in self.records['per_packet'] if p['bucket'] == skipped['bucket'])
        window = next(w for w in as_registered(json.loads((ROOT / packet / 'windows.json').read_text())['windows'], PACKET.name)
                      if w['id'] == skipped['id'])
        registry = copy.deepcopy(self.registry)
        registry['windows'].append(window)
        merged = sorted((w['start'], w['end']) for w in registry['windows'] if w['target'] == 'node115')
        self.assertTrue(any(b > c for (_, b), (c, _) in zip(merged, merged[1:])))


if __name__ == '__main__':
    unittest.main()
