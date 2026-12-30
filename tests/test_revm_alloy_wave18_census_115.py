"""Verification and negative controls for RE-002-node115-revm-alloy-wave18-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'tools/byte_progress.py').is_file():
    for p in Path(__file__).resolve().parents:
        if (p / 'tools/byte_progress.py').is_file():
            ROOT = p
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-revm-alloy-wave18-census'
if not PACKET.is_dir():
    PACKET = Path(__file__).resolve().parents[1] / 'RE-002-node115-revm-alloy-wave18-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('revm_alloy_w18_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RevmAlloyWave18Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_manifest_and_forbid_unsafe(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-revm-alloy-wave18-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'decoder-replay.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_revm/Cargo.toml', 'harness/bin_revm/src/main.rs', 'harness/lib_revm/Cargo.toml', 'harness/lib_revm/src/lib.rs', 'licenses.json', 'metadata-replay/README.md', 'metadata-replay/after.log', 'metadata-replay/before.log', 'metadata-replay/peers.log'])
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for rel_src in ('harness/lib_revm/src/lib.rs', 'harness/bin_revm/src/main.rs'):
            src = (PACKET / rel_src).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

    def test_signal_placement_needs_the_same_body_and_pinned_file(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            report = root / 'research/work-items/signal/linked-comparison.json'
            report.parent.mkdir(parents=True)
            path = str(report.relative_to(root))
            digest = '1' * 64
            record = dict(id=self.mod.WINDOW_PREFIX + '5c68390', start=0x5c68390,
                          end=0x5c68428, sha256=digest)
            row = dict(record, evidence=path, source={'body_sha256': digest},
                       target_body_sha256=digest, prior_candidate={'source': {}})

            def scan(extra, *, pinned=True):
                report.write_text(json.dumps({'records': [{**record, **extra}]}))
                sha = hashlib.sha256(report.read_bytes()).hexdigest()
                db = {'schema_version': 1, 'windows': [row], 'evidence_sha256': {path: sha if pinned else '0' * 64}}
                (root / 'research/byte-windows.json').write_text(json.dumps(db))
                return self.mod.load_occupied_intervals()

            self.assertEqual(scan({}), [])
            self.assertTrue(scan({}, pinned=False))
            for change in [{'id': 'other'}, {'end': record['end'] + 1},
                           {'start': record['start'] - 1}, {'sha256': '2' * 64}]:
                with self.subTest(change=change):
                    self.assertTrue(scan(change))

    def test_only_a_row_about_the_same_registered_window_follows_it(self):
        follows, mine = self.mod.follows_own_window, self.census['windows'][0]
        live, = (w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'] == mine['id'])
        row = {'id': mine['id'], 'target_body_sha256': live['target_body_sha256']}
        self.assertTrue(follows(row, mine, live))
        self.assertTrue(follows({'target_body_sha256': live['target_body_sha256']}, mine, live))
        for other in (dict(row, id='peer'), dict(row, target_body_sha256='0' * 64), {'id': mine['id']}, {},
                      {'placed_hex': 'c3'}, {'placed_hex': 'xx'}):
            self.assertFalse(follows(other, mine, live))
        # The caller looks both up by the row's extent, so any other extent gives None.
        self.assertFalse(follows(row, None, None))
        self.assertFalse(follows(row, mine, dict(live, id='peer')))

    def test_peer_row_repeats_own_window_only_with_the_same_body(self):
        repeats = self.mod.repeats_own_window
        mine = self.census['windows'][0]
        registered = dict(mine, target_body_sha256='2' * 64)
        body = mine['source_body_sha256']
        placed = dict(id=mine['id'], start=mine['start'], end=mine['end'],
                      unlinked_sha256=body, target_body_sha256='2' * 64)
        rebuilt = dict(start=mine['start'], end=mine['end'], source_body_sha256=body)
        self.assertTrue(repeats(placed, mine, registered))
        self.assertTrue(repeats(rebuilt, mine, registered))
        for row in (dict(placed, unlinked_sha256='3' * 64), dict(placed, id='another-window'),
                    dict(placed, target_body_sha256='4' * 64), dict(rebuilt, source_body_sha256='3' * 64),
                    dict(rebuilt, target_body_sha256='4' * 64), dict(rebuilt, id=mine['id'])):
            with self.subTest(row=row):
                self.assertFalse(repeats(row, mine, registered))
        self.assertFalse(repeats(placed, None, registered))
        self.assertFalse(repeats(placed, mine, None))
        self.assertFalse(repeats(placed, mine, dict(registered, id='another-window')))

    def test_archived_decoder_references_need_bound_source_and_placement(self):
        from copy import deepcopy

        snapshot = (ROOT / self.mod.DECODER_AUDIT).read_bytes()
        registry = byte_progress.load_registry(ROOT)
        pins = registry['evidence_sha256']
        keys = {(a, a + 85) for a in (0x295fe20, 0x45b5be0, 0x5334ba0)}
        mine, live = [{(w['start'], w['end']): w for w in table['windows']
                       if (w['start'], w['end']) in keys} for table in (self.census, registry)]
        repeats = self.mod.archived_decoder_repeats
        self.assertEqual(repeats(snapshot, mine, live, pins), keys)
        changed = json.loads(snapshot)
        row = next(r for r in changed['records'] if r['start'] == 0x295fe20)
        row['source'] += 1
        self.assertFalse(repeats(json.dumps(changed).encode(), mine, live, pins))
        first = (0x295fe20, 0x295fe75)
        current = live[first]
        for path in (current['source']['path'], current['evidence'],
                     current['prior_candidate']['evidence'], current['prior_candidate']['source']['path'],
                     'research/work-items/RE-010-alt-action-deserializers/bodies.bin'):
            with self.subTest(pin=path):
                self.assertFalse(repeats(snapshot, mine, live, {**pins, path: '0' * 64}))
        for keys_changed, value in ((('id',), 'unrelated'), (('end',), first[1] + 1),
                                    (('target_body_sha256',), '0' * 64),
                                    (('prior_candidate', 'source', 'body_sha256'), '0' * 64),
                                    (('prior_candidate', 'relocations', 'pointer'), ['windows', 549, 'relocations']),
                                    (('source', 'offset'), current['source']['offset'] + 1),
                                    (('relocations', 'pointer'), ['records', 751, 'relocations'])):
            with self.subTest(path=keys_changed):
                changed = deepcopy(live)
                container = changed[first]
                for k in keys_changed[:-1]:
                    container = container[k]
                container[keys_changed[-1]] = value
                self.assertEqual(repeats(snapshot, mine, changed, pins), keys - {first})
        changed = deepcopy(mine)
        changed[first]['relocations'][0]['offset'] += 1
        self.assertEqual(repeats(snapshot, changed, live, pins), keys - {first})

    def test_metadata_cannot_exempt_new_comparisons(self):
        mod = self.mod
        mine = {(w['start'], w['end']): w for w in self.census['windows']}
        live = {(w['start'], w['end']): w for w in byte_progress.load_registry(ROOT)['windows']
                if w['id'].startswith(mod.WINDOW_PREFIX)}
        for path, count, size in ((mod.OWNERS, 61, 6704), (mod.RPC, 1, 158), (mod.ANCHOR_SUBSET, 3, 249)):
            raw = (ROOT / path).read_bytes()
            kept = mod.metadata_extents(path, raw, mine, live)
            self.assertEqual((len(kept), sum(b - a for a, b in kept)), (count, size))
            self.assertFalse(mod.metadata_extents('other.json', raw, mine, live))
            doc = json.loads(raw)
            rows = doc if path in (mod.OWNERS, mod.ANCHOR_SUBSET) else doc['windows']
            rows[0]['source_body_sha256'] = '0' * 64
            self.assertFalse(mod.metadata_extents(path, json.dumps(doc).encode(), mine, live))
            for key in kept:
                if path == mod.ANCHOR_SUBSET:
                    source = {**live[key]['source'], 'offset': live[key]['source']['offset'] + 1}
                    altered = {**live, key: {**live[key], 'source': source}}
                    self.assertEqual(mod.metadata_extents(path, raw, mine, altered), kept - {key})
                    wrong = {**mine, key: {**mine[key], 'source_body_sha256': '0' * 64}}
                    self.assertEqual(mod.metadata_extents(path, raw, wrong, live), kept - {key})
                altered = dict(live)
                field = 'dependency' if path == mod.OWNERS else 'target_body_sha256'
                for name in ('id', field):
                    altered[key] = {**live[key], name: 'changed'}
                    self.assertEqual(mod.metadata_extents(path, raw, mine, altered), kept - {key})

    def test_disjoint_from_registry_and_peers(self):
        occupied = self.mod.load_occupied_intervals()
        for w in self.census['windows']:
            self.assertFalse(
                self.mod.overlaps_any(occupied, w['start'], w['end']),
                f"overlap at {hex(w['start'])}",
            )
            self.assertEqual(w['component'], 'evm')
            self.assertTrue(w.get('dependency'))
            self.assertTrue(w['relocation_qualified'])
        bw = byte_progress.load_registry(ROOT)
        reg_rows = [w for w in bw['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        if reg_rows:
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
            rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
            self.assertEqual(
                (len(rows), sum(r['bytes'] for r in rows)),
                (self.census['window_count'], self.census['total_bytes']),
            )
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_reject_bad_symbols_mutation_and_first_party_leak(self):
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN23hl_node115_revm_w18_lib12exercise_all17h0000000000000000E'))
        self.assertEqual(
            self.mod.classify_symbol('_ZN15revm_precompile5bn2547run_add17h0000000000000000E'),
            ('vendored-crates:revm-precompile', 'revm-precompile'),
        )
        self.assertTrue(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/l1/src/evm.rs'))
        self.assertFalse(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/z_vendor/revm/src/lib.rs'))

        if self.census['windows']:
            bodies = (PACKET / 'bodies.bin').read_bytes()
            w = self.census['windows'][0]
            src = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
            masked = set()
            for r in w['relocations']:
                masked.update(range(r['offset'], r['offset'] + r['width']))
            i = next(k for k in range(len(src)) if k not in masked)
            mut = bytearray(src)
            mut[i] ^= 0xff
            self.assertFalse(byte_progress.compare(bytes(mut), src, w['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
