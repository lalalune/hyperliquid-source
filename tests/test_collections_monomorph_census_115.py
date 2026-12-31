"""Tests for RE-002-node115-collections-monomorph-census."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'artifacts/node/115/hl-node').is_file():
    for parent in Path(__file__).resolve().parents:
        if (parent / 'artifacts/node/115/hl-node').is_file():
            ROOT = parent
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-collections-monomorph-census'
if not PACKET.is_dir():
    PACKET = ROOT / 'work/scratch/wave12-collections/RE-002-node115-collections-monomorph-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census_module():
    spec = importlib.util.spec_from_file_location('coll_w12_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCollectionsMonomorphCensus115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census_module()
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.text, cls.rodata, cls.datarelro, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_packet_end_to_end(self):
        self.mod.verify(rebuild=False)
        self.assertEqual(self.doc['window_count'], len(self.doc['windows']))
        self.assertGreaterEqual(self.doc['window_count'], 3500)
        self.assertGreaterEqual(self.doc['total_bytes'], 2600000)
        self.assertEqual(self.doc['component'], 'foundation')
        self.assertEqual(set(self.doc['by_dependency_bytes']), {'rust-alloc', 'rust-core'})
        self.assertEqual(self.doc['rejected_non_sysroot_location'], 0)

    def test_disassembly_observations_leave_source_evidence_occupied(self):
        from census_evidence import is_target_disassembly
        for dirname, filename in (
            ('RE-005-asset-metadata-encoder-115', 'native.json'),
            ('RE-009-ctx-encoder-115', 'contexts.json'),
        ):
            data = json.loads((PACKET.parent / dirname / filename).read_bytes())
            rows = data if isinstance(data, list) else data['records']
            self.assertTrue(rows)
            for row in rows:
                self.assertTrue(is_target_disassembly(row))
                self.assertFalse(is_target_disassembly(dict(row, source='compiled.o')))

    def test_nested_driftsort_placement_requires_matching_extent_and_digest(self):
        from census_evidence import own_placements
        uid = 'node115-coll-w12-5cc8b40'
        db = byte_progress.load_registry(ROOT)
        row, = [r for r in db['windows'] if r['id'] == uid]
        db['windows'] = [row]
        prior = row['prior_candidate']
        path = prior['evidence']
        key = (ROOT / path, uid, row['start'], row['end'], prior['source']['body_sha256'])
        prefix = self.mod.WINDOW_PREFIX
        known = own_placements(ROOT, db, prefix)
        self.assertIn(key, known)
        self.assertIn((ROOT / prior['prior_candidate']['path'], *key[1:4], row['target_body_sha256']), known)
        for field in ('id', 'start', 'end', 'target_body_sha256'):
            row['prior_candidate'] = dict(prior, **{field: None})
            self.assertNotIn(key, own_placements(ROOT, db, prefix))
        row['prior_candidate'] = prior
        db['evidence_sha256'][path] = '0' * 64
        self.assertNotIn(key, own_placements(ROOT, db, prefix))

    def test_reserve_helper_references_cannot_hide_conflicting_claims(self):
        helper = next(w for w in self.doc['windows'] if w['start'] == 0x5963a10)
        owner = dict(helper, source={'body_sha256': helper['source_body_sha256']})
        repeat = dict(source_size=142, comparison={'relocation_qualified': True},
                      source_body_sha256=helper['source_body_sha256'],
                      target_body_sha256=helper['target_body_sha256'])
        failed = dict(repeat, source_size=127, comparison=None)
        check = self.mod.repeats_owned_comparison
        self.assertTrue(check(repeat, owner))
        alternate = repeat.copy()
        alternate['source_length'] = alternate.pop('source_size')
        self.assertTrue(check(alternate, owner))
        self.assertFalse(check(dict(alternate, source_size=127), owner))
        self.assertFalse(check(dict(alternate, source_length=127), owner))
        self.assertFalse(check(dict(alternate, source_body_sha256='0' * 64), owner))
        self.assertTrue(check(failed, owner))
        self.assertFalse(check(repeat, None))  # no exact registered bounds
        self.assertFalse(check(dict(repeat, id='second-claim'), owner))
        self.assertFalse(check(dict(repeat, source_body_sha256='0' * 64), owner))
        self.assertFalse(check(dict(failed, target_body_sha256='0' * 64), owner))
        self.assertFalse(check(dict(repeat, source_size=127), owner))

    def test_btree_drop_repeat_requires_exact_linked_elf_body(self):
        check = self.mod.repeats_btree_drop
        row = {'size': 139, 'sha256': 'a' * 64}
        owner = dict(start=0x1537060, end=0x15370eb, target_body_sha256=row['sha256'],
                     source=dict(body_sha256=row['sha256']))
        self.assertTrue(check(owner, row))
        self.assertFalse(check(None, row))
        self.assertFalse(check(dict(owner, end=owner['end'] + 1), row))
        self.assertFalse(check(owner, dict(row, sha256='b' * 64)))
        self.assertFalse(check(dict(owner, source=dict(body_sha256='b' * 64)), row))

    def test_reader_replays_require_original_model_and_linked_owner(self):
        check = self.mod.repeats_reader_model
        live = byte_progress.load_registry(ROOT)['windows']
        for packet, start, end in (
            ('RE-002-node115-elf-json-small-map', 0x23a5040, 0x23a51b7),
            ('RE-001-node115-foundation-small-map-json-wave2', 0x23a5040, 0x23a51b7),
            ('RE-001-node115-foundation-small-map-json-wave3', 0x23a5040, 0x23a51b7),
            ('RE-002-node115-elf-rmp-action-readers', 0x5ca92d0, 0x5ca933c),
            ('RE-002-node115-elf-rmp-message-readers', 0x5ca92d0, 0x5ca933c),
            ('RE-002-node115-elf-rmp-struct-readers', 0x5ca92d0, 0x5ca933c),
        ):
            data = json.loads((PACKET.parent / packet / 'records.json').read_bytes())
            row, = [r for r in data['records'] if r['start'] == start]
            model = data['models'][row['model']]
            original, = [w for w in self.doc['windows'] if w['start'] == start]
            owner, = [w for w in live if w['start'] < end and start < w['end']]
            src = owner['source']
            offset = self.text['offset'] + start - self.text['address']
            linked = (ROOT / src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
            self.assertEqual(self.fde_by_start[start], end)
            self.assertEqual(linked, self.target[offset:offset + end - start])
            self.assertTrue(check(row, model, owner, original))
            for bad in (None, dict(owner, id='other'), dict(owner, end=end - 1),
                        dict(owner, target='other'), dict(owner, source=dict(body_sha256='0' * 64))):
                self.assertFalse(check(row, model, bad, original))
            for bad in (dict(row, id='new'), dict(row, sha256='0' * 64), dict(row, start=start + 1)):
                self.assertFalse(check(bad, model, owner, original))
            for bad in (dict(model, body=model['body'][2:]), dict(model, fields=model['fields'][1:])):
                self.assertFalse(check(row, bad, owner, original))

    def test_pinned_helper_snapshot_requires_original_and_linked_bytes(self):
        path = PACKET.parent / self.mod.HELPER_SNAPSHOT
        row = next(r for r in json.loads(path.read_bytes())
                   if r['id'] == 'node115-coll-w12-2ef3770')
        original = next(w for w in self.doc['windows'] if w['id'] == row['id'])
        owner = next(w for w in byte_progress.load_registry(ROOT)['windows']
                     if w['id'] == row['id'])
        check = self.mod.repeats_helper_snapshot
        self.assertTrue(check(path, row, owner, original))
        src = row['source']
        body = (ROOT / src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
        offset = self.text['offset'] + row['start'] - self.text['address']
        self.assertEqual(self.fde_by_start[row['start']], row['end'])
        self.assertEqual(body, self.target[offset:offset + row['end'] - row['start']])
        self.assertFalse(check(path.with_name('unreviewed.json'), row, owner, original))
        self.assertFalse(check(path, row, None, original))
        self.assertFalse(check(path, row, owner, None))
        for field, value in (('id', 'other'), ('target', 'other'),
                             ('start', row['start'] + 1), ('end', row['end'] - 1),
                             ('target_body_sha256', '0' * 64), ('relocations', [])):
            with self.subTest(field=field):
                self.assertFalse(check(path, dict(row, **{field: value}), owner, original))
                self.assertFalse(check(path, row, dict(owner, **{field: value}), original))
        for field in ('id', 'target', 'start', 'end', 'target_body_sha256'):
            self.assertFalse(check(path, row, owner, dict(original, **{field: None})))
            bad = copy.deepcopy(owner)
            bad['prior_candidate'][field] = None
            self.assertFalse(check(path, row, bad, original))
        bad = copy.deepcopy(owner)
        bad['prior_candidate']['source']['body_sha256'] = '0' * 64
        self.assertFalse(check(path, row, bad, original))
        self.assertFalse(check(path, row, owner, dict(original, source_body_sha256='0' * 64)))
        # Preserve the pin: neither edited snapshot bytes nor linked code corruption
        # may turn a conflicting record into an ignored reference.
        read_bytes = Path.read_bytes
        for corrupt_path, index in ((path, 0), (ROOT / src['path'], src['offset'])):
            def corrupted(p):
                data = read_bytes(p)
                if p == corrupt_path:
                    data = bytearray(data)
                    data[index] ^= 1
                    return bytes(data)
                return data
            with patch.object(Path, 'read_bytes', corrupted):
                self.assertFalse(check(path, row, owner, original))

    def test_pinned_instruction_export_matches_target_not_a_source_claim(self):
        path = PACKET.parent / self.mod.TARGET_OBSERVATIONS
        row = next(r for r in json.loads(path.read_bytes())['windows']
                   if r['start'] == '0x43bbcd0')
        original = next(w for w in self.doc['windows'] if w['start'] == 0x43bbcd0)
        check = self.mod.repeats_target_observation
        self.assertTrue(check(path, row, original))
        body = b''.join(bytes.fromhex(r[1]) for r in row['rows'])
        offset = self.text['offset'] + original['start'] - self.text['address']
        self.assertEqual(self.fde_by_start[original['start']], original['end'])
        self.assertEqual(body, self.target[offset:offset + len(body)])
        owner = next(w for w in byte_progress.load_registry(ROOT)['windows']
                     if w['id'] == original['id'])
        src = owner['source']
        self.assertEqual((ROOT / src['path']).read_bytes()[src['offset']:src['offset'] + src['length']], body)
        self.assertEqual(owner['prior_candidate']['source']['body_sha256'], original['source_body_sha256'])
        self.assertFalse(check(path.with_name('unreviewed.json'), row, original))
        self.assertFalse(check(path, row, None))
        for bad in (dict(row, source='compiled.o'), dict(row, id=original['id']),
                    dict(row, start='0x43bbcd1'), dict(row, end='0x43bbd33'),
                    dict(row, rows=row['rows'][:-1])):
            self.assertFalse(check(path, bad, original))
        for field, value in (('target', 'other'), ('start', original['start'] + 1),
                             ('end', original['end'] - 1), ('target_body_sha256', '0' * 64)):
            self.assertFalse(check(path, row, dict(original, **{field: value})))
        for index in (0, 1):  # corrupt instruction address or instruction bytes
            bad = copy.deepcopy(row)
            bad['rows'][0][index] = '0x43bbcd1' if index == 0 else '4056'
            self.assertFalse(check(path, bad, original))
        read_bytes = Path.read_bytes
        def corrupted(p):
            data = read_bytes(p)
            return data + b' ' if p == path else data
        with patch.object(Path, 'read_bytes', corrupted):
            self.assertFalse(check(path, row, original))

    def test_raw_negative_requires_distinct_lengths_and_both_hashes(self):
        check = self.mod.raw_length_mismatch
        packet = dict(target=self.mod.TARGET_SHA256, masks=[])
        owner = dict(start=8, end=11, target_body_sha256=hashlib.sha256(b'abc').hexdigest())
        row = dict(raw='616263', source='6162', target_length=3, source_length=2,
                   source_sha256=hashlib.sha256(b'ab').hexdigest())
        self.assertTrue(check(packet, row, owner))
        self.assertFalse(check(dict(packet, target='0' * 64), row, owner))
        self.assertFalse(check(packet, row, None))
        for change in (dict(raw='616264'), dict(source='6163'), dict(source='zz'),
                       dict(id='claimed'), dict(comparison={}), dict(source_length=3),
                       dict(source='616263', source_length=3, source_sha256=owner['target_body_sha256'])):
            self.assertFalse(check(packet, dict(row, **change), owner))

    def test_repeated_census_comparison_requires_both_own_digests(self):
        # RE-004-node115-pair-indices and RE-005-ser-a-greeting-records list
        # this census's own body against the same #115 bytes without an id.
        check = self.mod.repeats_census_comparison
        by_extent = {(w['start'], w['end']): w for w in self.doc['windows']}
        for rel, start in (('RE-004-node115-pair-indices/census.json', 0x231dc90),
                           ('RE-005-ser-a-greeting-records/records.json', 0x231e050)):
            rows = json.loads((PACKET.parent / rel).read_bytes())['records']
            row, = [r for r in rows if r.get('start') == start]
            original = by_extent[row['start'], row['end']]
            self.assertTrue(check(row, original))
            self.assertFalse(check(row, None))
            self.assertFalse(check(dict(row, id='claimed'), original))
            for key in ('source_body_sha256', 'target_body_sha256'):
                self.assertFalse(check(dict(row, **{key: '0' * 64}), original))
                self.assertFalse(check({k: v for k, v in row.items() if k != key}, original))

    def test_registered_owner_copy_must_equal_live_row(self):
        # RE-012-i3921-info-api-rebuild-coin-helper/helpers.json copies the
        # registry row that holds node115-coll-w12-2ef3770.
        check = self.mod.repeats_registered_owner
        uid = 'node115-coll-w12-2ef3770'
        owner, = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'] == uid]
        original, = [w for w in self.doc['windows'] if w['id'] == uid]
        rows = json.loads((PACKET.parent / 'RE-012-i3921-info-api-rebuild-coin-helper/helpers.json').read_bytes())
        row, = [r for r in rows if r.get('id') == uid]
        self.assertTrue(check(row, owner, original))
        self.assertFalse(check(row, None, original))
        self.assertFalse(check(row, owner, None))
        for change in (dict(id='node115-other'), dict(end=row['end'] + 1),
                       dict(target_body_sha256='0' * 64), dict(source=dict(row['source'], offset=0))):
            self.assertFalse(check(dict(row, **change), owner, original))
        self.assertFalse(check(row, dict(owner, label='other'), original))

    def test_manifest_and_licenses(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-collections-monomorph-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_coll/Cargo.toml', 'harness/bin_coll/src/main.rs', 'harness/lib_coll/Cargo.toml', 'harness/lib_coll/src/btree.rs', 'harness/lib_coll/src/lib.rs', 'harness/lib_coll/src/sort.rs', 'harness/lib_coll/src/vd.rs', 'i3929-overlap-repair.md', 'i3929-reader-replay/README.md', 'i3929-reader-replay/after.log', 'i3929-reader-replay/before.log', 'i3929-reader-replay/build.log', 'i3929-reader-replay/linked.log', 'i3929-reader-replay/readers.log', 'i3929-reader-replay/stale-pin.log', 'i3929-reader-replay/target.log', 'licenses.json'])
        manifest = PACKET / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 13)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f'Missing manifest file: {rel}')
            self.assertEqual(self.mod.sha(p.read_bytes()), digest, f'SHA mismatch: {rel}')
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(licenses.get('core (rustc 1.95.0 sysroot)'), 'MIT OR Apache-2.0')
        self.assertEqual(licenses.get('alloc (rustc 1.95.0 sysroot)'), 'MIT OR Apache-2.0')

    def test_harness_forbid_unsafe_and_zero_drop_glue(self):
        for rel in (
            'harness/lib_coll/src/lib.rs',
            'harness/lib_coll/src/btree.rs',
            'harness/lib_coll/src/vd.rs',
            'harness/lib_coll/src/sort.rs',
            'harness/bin_coll/src/main.rs',
        ):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)
        self.assertTrue(all('drop_in_place' not in w['source_symbol'] for w in self.doc['windows']))
        self.assertTrue(all('hl_w12_coll' not in w['source_symbol'] for w in self.doc['windows']))

    def test_negative_controls_rejected(self):
        w = next(x for x in self.doc['windows'] if x['sysroot_locations'])
        s, e = w['start'], w['end']
        body = self.bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        rels = w['relocations']
        t_va, t_off = self.text['address'], self.text['offset']
        tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]

        # 1. Single unmasked byte flip must fail byte_progress.compare
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + r['width'])}
        flip_i = next(i for i in range(len(body)) if i not in masked)
        bad_body = bytearray(body)
        bad_body[flip_i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad_body), tgt, rels)['relocation_qualified'])

        # 2. Truncated FDE extent must fail FDE exact-match check
        self.assertNotEqual(self.fde_by_start.get(s), e - 1)

        # 3. drop_in_place / harness symbols must be rejected by classify_symbol
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr42drop_in_place$LT$alloc..collections..btree$GT$17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN14hl_w12_coll_lib5btree7ex_btree17h1234E'))

        # 4. First-party Location VA must be rejected by check_location_proof
        poisoned_loc_map = dict(self.loc_by_va)
        for r in rels:
            if r['type'] == 2:
                import struct
                disp = struct.unpack_from('<i', self.target, t_off + (s - t_va) + r['offset'])[0]
                tva = s + r['offset'] + disp - r['addend']
                if tva in poisoned_loc_map:
                    poisoned_loc_map[tva] = '/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42'
                    break
        self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned_loc_map, s, rels))


if __name__ == '__main__':
    unittest.main()
