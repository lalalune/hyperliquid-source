"""Wave-21 indexmap/hashbrown family census (RE-002) for node #115: verifier, counts, ids, overlap,
relaxation, crate-version and corruption controls."""
import bisect
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w21-ihb-'


def load_census():
    spec = importlib.util.spec_from_file_location('w21_ihb_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave21IndexmapHashbrownCensus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.C = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            data = (PACKET / name.strip()).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def test_target_digest(self):
        self.assertEqual(self.doc['target']['sha256'], TARGET_SHA256)
        self.assertEqual(hashlib.sha256((ROOT / 'artifacts/node/115/hl-node').read_bytes()).hexdigest(), TARGET_SHA256)

    def test_verifier_passes_and_counts(self):
        n, total, raw = self.C.verify()
        s = self.doc['summary']
        self.assertEqual((n, total, raw), (s['window_count'], s['total_bytes'], s['raw_equal_bytes']))
        self.assertEqual(n, len(self.doc['windows']))
        self.assertGreater(n, 0)
        self.assertEqual(s['first_party_windows'], 0)
        self.assertEqual(sum(v['windows'] for v in s['by_crate'].values()), n)
        self.assertEqual(sum(v['bytes'] for v in s['by_crate'].values()), total)

    def test_ids_attribution_and_registry_shape(self):
        keys = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
                'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
        ids = set()
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), keys)
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'harness/hb16/Cargo.lock', 'harness/hb16/Cargo.toml', 'harness/hb16/bin_hb16/Cargo.toml', 'harness/hb16/bin_hb16/src/main.rs', 'harness/hb16/lib_hb16/Cargo.toml', 'harness/hb16/lib_hb16/src/lib.rs', 'harness/hb_mid/Cargo.lock', 'harness/hb_mid/Cargo.toml', 'harness/hb_mid/bin_hb_mid/Cargo.toml', 'harness/hb_mid/bin_hb_mid/src/main.rs', 'harness/hb_mid/bin_hb_mid_x/Cargo.toml', 'harness/hb_mid/bin_hb_mid_x/src/main.rs', 'harness/hb_mid/lib_hb_mid/Cargo.toml', 'harness/hb_mid/lib_hb_mid/src/lib.rs', 'harness/hb_mid/lib_hb_mid_x/Cargo.toml', 'harness/hb_mid/lib_hb_mid_x/src/lib.rs', 'harness/hb_small/Cargo.lock', 'harness/hb_small/Cargo.toml', 'harness/hb_small/bin_hb_small/Cargo.toml', 'harness/hb_small/bin_hb_small/src/main.rs', 'harness/hb_small/bin_hb_small_x/Cargo.toml', 'harness/hb_small/bin_hb_small_x/src/h.rs', 'harness/hb_small/bin_hb_small_x/src/heavy.rs', 'harness/hb_small/bin_hb_small_x/src/main.rs', 'harness/hb_small/lib_hb_small/Cargo.toml', 'harness/hb_small/lib_hb_small/src/lib.rs', 'harness/hb_tls/Cargo.lock', 'harness/hb_tls/Cargo.toml', 'harness/hb_tls/bin_hb_tls/Cargo.toml', 'harness/hb_tls/bin_hb_tls/src/main.rs', 'harness/hb_tls/lib_hb_tls/Cargo.toml', 'harness/hb_tls/lib_hb_tls/src/lib.rs', 'harness/im_large/Cargo.lock', 'harness/im_large/Cargo.toml', 'harness/im_large/bin_im_large/Cargo.toml', 'harness/im_large/bin_im_large/src/main.rs', 'harness/im_large/lib_im_large/Cargo.toml', 'harness/im_large/lib_im_large/src/lib.rs', 'harness/im_small/Cargo.lock', 'harness/im_small/Cargo.toml', 'harness/im_small/bin_im_small/Cargo.toml', 'harness/im_small/bin_im_small/src/main.rs', 'harness/im_small/bin_im_small_x/Cargo.toml', 'harness/im_small/bin_im_small_x/src/main.rs', 'harness/im_small/lib_im_small/Cargo.toml', 'harness/im_small/lib_im_small/src/lib.rs', 'harness/im_small/lib_im_small_x/Cargo.toml', 'harness/im_small/lib_im_small_x/src/lib.rs', 'harness/mix/Cargo.lock', 'harness/mix/Cargo.toml', 'harness/mix/bin_mix/Cargo.toml', 'harness/mix/bin_mix/src/main.rs', 'harness/mix/bin_mix_a/Cargo.toml', 'harness/mix/bin_mix_a/src/main.rs', 'harness/mix/bin_mix_b/Cargo.toml', 'harness/mix/bin_mix_b/src/main.rs', 'harness/mix/bin_mix_c/Cargo.toml', 'harness/mix/bin_mix_c/src/main.rs', 'harness/mix/bin_mix_d/Cargo.toml', 'harness/mix/bin_mix_d/src/main.rs', 'harness/mix/bin_mix_e/Cargo.toml', 'harness/mix/bin_mix_e/src/main.rs', 'harness/mix/bin_mix_f/Cargo.toml', 'harness/mix/bin_mix_f/src/main.rs', 'harness/mix/bin_mix_h/Cargo.toml', 'harness/mix/bin_mix_h/src/main.rs', 'harness/mix/bin_mix_k/Cargo.toml', 'harness/mix/bin_mix_k/src/main.rs', 'harness/mix/bin_mix_l/Cargo.toml', 'harness/mix/bin_mix_l/src/main.rs', 'harness/mix/bin_mix_m/Cargo.toml', 'harness/mix/bin_mix_m/src/main.rs', 'harness/mix/bin_mix_o/Cargo.toml', 'harness/mix/bin_mix_o/src/main.rs', 'harness/mix/bin_mix_p/Cargo.toml', 'harness/mix/bin_mix_p/src/main.rs', 'harness/mix/bin_mix_q/Cargo.toml', 'harness/mix/bin_mix_q/src/main.rs', 'harness/mix/bin_mix_r/Cargo.toml', 'harness/mix/bin_mix_r/src/main.rs', 'harness/mix/bin_mix_s/Cargo.toml', 'harness/mix/bin_mix_s/src/main.rs', 'harness/mix/bin_mix_t/Cargo.toml', 'harness/mix/bin_mix_t/src/main.rs', 'harness/mix/bin_mix_u/Cargo.toml', 'harness/mix/bin_mix_u/src/main.rs', 'harness/mix/bin_mix_v/Cargo.toml', 'harness/mix/bin_mix_v/src/main.rs', 'harness/mix/bin_mix_w/Cargo.toml', 'harness/mix/bin_mix_w/src/main.rs', 'harness/mix/bin_mix_x/Cargo.toml', 'harness/mix/bin_mix_x/src/main.rs', 'harness/mix/bin_mix_y/Cargo.toml', 'harness/mix/bin_mix_y/src/main.rs', 'harness/mix/bin_mix_z/Cargo.toml', 'harness/mix/bin_mix_z/src/main.rs', 'harness/mix/common/fill.rs', 'harness/mix/common/types.rs', 'harness/mix/gen.py', 'harness/mix/lib_mix/Cargo.toml', 'harness/mix/lib_mix/src/lib.rs', 'harness/mix/lib_mix_a/Cargo.toml', 'harness/mix/lib_mix_a/src/lib.rs', 'harness/mix/lib_mix_b/Cargo.toml', 'harness/mix/lib_mix_b/src/lib.rs', 'harness/mix/lib_mix_c/Cargo.toml', 'harness/mix/lib_mix_c/src/lib.rs', 'harness/mix/lib_mix_d/Cargo.toml', 'harness/mix/lib_mix_d/src/lib.rs', 'harness/mix/lib_mix_e/Cargo.toml', 'harness/mix/lib_mix_e/src/lib.rs', 'harness/mix/lib_mix_f/Cargo.toml', 'harness/mix/lib_mix_f/src/lib.rs', 'harness/mix/lib_mix_h/Cargo.toml', 'harness/mix/lib_mix_h/src/lib.rs', 'harness/mix/lib_mix_k/Cargo.toml', 'harness/mix/lib_mix_k/src/lib.rs', 'harness/mix/lib_mix_l/Cargo.toml', 'harness/mix/lib_mix_l/src/lib.rs', 'harness/mix/lib_mix_m/Cargo.toml', 'harness/mix/lib_mix_m/src/lib.rs', 'harness/mix/lib_mix_o/Cargo.toml', 'harness/mix/lib_mix_o/src/lib.rs', 'harness/mix/lib_mix_p/Cargo.toml', 'harness/mix/lib_mix_p/src/lib.rs', 'harness/mix/lib_mix_q/Cargo.toml', 'harness/mix/lib_mix_q/src/lib.rs', 'harness/mix/lib_mix_r/Cargo.toml', 'harness/mix/lib_mix_r/src/lib.rs', 'harness/mix/lib_mix_s/Cargo.toml', 'harness/mix/lib_mix_s/src/lib.rs', 'harness/mix/lib_mix_t/Cargo.toml', 'harness/mix/lib_mix_t/src/lib.rs', 'harness/mix/lib_mix_u/Cargo.toml', 'harness/mix/lib_mix_u/src/lib.rs', 'harness/mix/lib_mix_v/Cargo.toml', 'harness/mix/lib_mix_v/src/lib.rs', 'harness/mix/lib_mix_w/Cargo.toml', 'harness/mix/lib_mix_w/src/lib.rs', 'harness/mix/lib_mix_x/Cargo.toml', 'harness/mix/lib_mix_x/src/lib.rs', 'harness/mix/lib_mix_y/Cargo.toml', 'harness/mix/lib_mix_y/src/lib.rs', 'harness/mix/lib_mix_z/Cargo.toml', 'harness/mix/lib_mix_z/src/lib.rs', 'licenses.json', 'windows.json'])
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertNotIn(w['id'], ids)
            ids.add(w['id'])
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['component'], 'foundation')
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            rec = self.doc['records'][i]
            self.assertEqual((rec['start'], rec['end'], rec['source_offset'], rec['source_body_sha256']),
                             (w['start'], w['end'], w['source']['offset'], w['source']['body_sha256']))
            self.assertTrue(rec['dependency_identity'].startswith('vendored-crates:'))
            self.assertTrue(rec['harness_program'].startswith('hl_w21_ihb_bin_'))

    def test_no_overlap_with_registry_or_self(self):
        bw = byte_progress.load_registry(ROOT)
        # Require the original candidate and identical target before
        # treating a linked interval as part of this census.
        linked = {w['start']: w for w in bw['windows']
                  if w.get('prior_candidate', {}).get('id', '').startswith(PREFIX)}
        proof = ROOT / 'research/work-items/RE-002-node115-hashbrown-wave21-link/linked-comparison.json'
        expected = {int(r['id'].rsplit('-', 1)[1], 16): r
                    for r in json.loads(proof.read_bytes())['records'] if r['id'].startswith(PREFIX)}
        self.assertEqual(set(expected), {0x2501f70, 0x2502130, 0x2a349b0, 0x3ee6620, 0x4e4fc70,
                                         0x4e50360, 0x4ef9360, 0x4efa590, 0x4efc810})
        checked = set(expected)
        for stem, count in [('hashbrown-wave21-link', 9), ('indexmap-wave21-drop-link', 103),
                            ('indexmap-wave21-core-link', 14), ('indexmap-wave21-map-link', 11),
                            ('hashbrown-lru-link', 2), ('indexmap-wave21-erase-link', 14),
                            ('indexmap-wave21-payload-link', 8), ('indexmap-wave21-unique-link', 6),
                            ('indexmap-wave21-default-link', 9), ('indexmap-wave21-wrappers-link', 11),
                            ('indexmap-wave21-vector-link', 2)]:
            file = ROOT / f'research/work-items/RE-002-node115-{stem}/linked-comparison.json'
            entries = [r for r in json.loads(file.read_bytes())['records'] if r['id'].startswith(PREFIX)]
            self.assertEqual(len(entries), count)
            for entry in entries:
                start = int(entry['id'].rsplit('-', 1)[1], 16)
                active = linked[start]
                self.assertEqual(active['id'], entry['id'])
                self.assertEqual(active['evidence'], str(file.relative_to(ROOT)))
                self.assertEqual(active['source']['body_sha256'], entry['sha256'])
                self.assertEqual(active['prior_candidate']['source']['body_sha256'], entry['unlinked_sha256'])
                checked.add(start)
        self.assertEqual(len(checked), 189)
        self.assertEqual(set(linked), {0x5c55760, 0x5c593b0} | checked)
        for active in linked.values():
            old = active['prior_candidate']
            self.assertEqual(active['id'], old['id'])
            self.assertEqual(active['dependency'], old['dependency'])
            self.assertNotEqual(active['source']['body_sha256'], old['source']['body_sha256'])
            self.assertIsNone(active['relocations'])
            self.assertEqual(active['source']['body_sha256'], old['target_body_sha256'])
            for field in ('start', 'end', 'target_body_sha256'):
                self.assertEqual(active[field], old[field])
        occ = sorted((w['start'], w['end']) for w in bw['windows'] if w.get('target') == 'node115'
                     and not w['id'].startswith(PREFIX))
        starts = [s for s, _ in occ]
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(starts, s)
            if i > 0:
                self.assertLessEqual(occ[i - 1][1], s, w['id'])
            if i < len(occ):
                self.assertGreaterEqual(occ[i][0], e, w['id'])

    def test_corrupted_body_fails(self):
        w = self.doc['windows'][0]
        rels = self.doc['records'][0]['relocations']
        masked = self.C.probe_exclusions(rels, w['end'] - w['start'])
        off = next(k for k in range(w['end'] - w['start']) if k not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + off] ^= 0xFF
        doc = copy.deepcopy(self.doc)
        doc['summary']['bodies_bin_sha256'] = hashlib.sha256(bytes(bad)).hexdigest()
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=bytes(bad))

    def test_shifted_window_fails(self):
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['start'] += 1
        doc['records'][0]['start'] += 1
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_relaxations_are_named_and_required(self):
        # Every TLS site carries an exact named psABI relaxation; removing the name must fail compare().
        relaxed = [(i, j) for i, r in enumerate(self.doc['records'])
                   for j, x in enumerate(r['relocations']) if x['kind'] in (19, 22)]
        for i, j in relaxed:
            self.assertIn(self.doc['records'][i]['relocations'][j].get('relaxation'),
                          ('tlsgd-gd-le', 'tlsgd-gd-ie', 'gottpoff-ie-le'))
        if not relaxed:
            self.skipTest('no TLS-relaxed windows in this packet')
        i, j = relaxed[0]
        doc = copy.deepcopy(self.doc)
        del doc['records'][i]['relocations'][j]['relaxation']
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_crate_version_matches_node_locations_and_program(self):
        for r in self.doc['records']:
            self.assertFalse(self.C.version_conflict(r['crate'], r['crate_version'], r['locations']), r['id'])
        self.assertTrue(self.C.version_conflict(
            'hashbrown', '0.15.2', ['/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.16.1/src/raw/mod.rs:224']))
        self.assertFalse(self.C.version_conflict(
            'hashbrown', '0.16.1', ['/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.16.1/src/raw/mod.rs:224']))

    def test_mislabelled_version_rejected(self):
        doc = copy.deepcopy(self.doc)
        i = next((i for i, r in enumerate(doc['records']) if r['crate'] == 'hashbrown'), None)
        if i is None:
            self.skipTest('no hashbrown windows')
        cur = doc['records'][i]['crate_version']
        doc['records'][i]['crate_version'] = '0.16.1' if cur == '0.15.2' else '0.15.2'
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_harness_trait_impl_on_crate_type_is_harness_owned(self):
        # Audit B1: <IndexMap as harness::Trait>::method is harness code even though Self is a crate type.
        sym = ('_ZN111_$LT$indexmap..map..IndexMap$LT$K$C$V$C$S$GT$$u20$as$u20$hl_w21_ihb_lib_mix_a..'
               'MapOps$LT$K$C$V$GT$$GT$5t_ins17h0123456789abcdefE')
        self.assertTrue(self.C.symbol_owner(sym).startswith('hl_w21_ihb_'))
        self.assertIsNone(self.C.classify_symbol(sym, 'hl_w21_ihb_bin_mix_a'))
        inherent = '_ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17h0123456789abcdefE'
        self.assertEqual(self.C.classify_symbol(inherent, 'hl_w21_ihb_bin_mix_a')[:2], ('indexmap', '2.7.1'))
        for r in self.doc['records']:
            self.assertNotRegex(r['source_symbol'], r'\$u20\$as\$u20\$hl_', r['id'])

    def test_first_party_locations_are_relative_paths(self):
        # Audit B4: node #115 stores first-party Location paths relative (l1/src/.., base/src/..).
        fp = self.C.is_first_party_location
        self.assertTrue(fp('l1/src/books.rs:19'))
        self.assertTrue(fp('base/src/l1_map/entry.rs:64'))
        self.assertTrue(fp('z_forks/revm/src/x.rs:1'))
        self.assertFalse(fp('/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs:762'))
        self.assertFalse(fp('/rustc/59807616e/library/core/src/panicking.rs:1'))
        self.assertFalse(fp('/rust/deps/hashbrown-0.16.1/src/raw/mod.rs:1'))
        for r in self.doc['records']:
            self.assertFalse(any(fp(l) for l in r['locations']), r['id'])
            self.assertFalse(any(self.C.is_sysroot_location(l) for l in r['locations']), r['id'])

    def test_program_versions_come_from_lockfiles(self):
        # Audit B2/B3/S5: one version per crate per program, read from the lane Cargo.lock closure.
        pv = self.C.PROGRAM_VERSIONS
        self.assertEqual(pv['hl_w21_ihb_bin_hb16']['hashbrown'], '0.16.1')
        self.assertEqual(pv['hl_w21_ihb_bin_hb16']['foldhash'], '0.2.0')
        self.assertIsNone(pv['hl_w21_ihb_bin_hb_small']['foldhash'])  # 0.1.5 + 0.2.0 (serde_json preserve_order)
        self.assertIsNone(pv['hl_w21_ihb_bin_im_small']['hashbrown'])  # lane sources use std HashMap/HashSet
        self.assertEqual(pv['hl_w21_ihb_bin_hb_mid']['hashbrown'], '0.15.2')
        for r in self.doc['records']:
            self.assertEqual(pv[r['harness_program']][r['crate']], r['crate_version'], r['id'])

    def test_program_swap_rejected(self):
        doc = copy.deepcopy(self.doc)
        i = next((i for i, r in enumerate(doc['records']) if r['crate'] == 'hashbrown'
                  and r['crate_version'] == '0.15.2'), None)
        if i is None:
            self.skipTest('no hashbrown 0.15.2 windows')
        doc['records'][i]['harness_program'] = 'hl_w21_ihb_bin_hb16'
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_unversioned_vendor_dir_and_location_resolution(self):
        # Audit S3: z_vendor/<crate>/ names a version other than those with their own versioned dirs.
        layout = {'hashbrown': {'0.15.2', '0.16.1'}}
        self.assertTrue(self.C.version_conflict('hashbrown', '0.15.2', ['/x/z_vendor/hashbrown/src/a.rs:1'], layout))
        self.assertFalse(self.C.version_conflict('foldhash', '0.1.5', ['/x/z_vendor/foldhash/src/a.rs:1'], layout))
        tpl = {'crate': 'hashbrown', 'versions': {'0.15.2': {'v': 1}, '0.16.1': {'v': 2}},
               'version_from_location_only': True}
        self.assertEqual(self.C.resolve_version(tpl, ['/x/z_vendor/hashbrown-0.16.1/src/raw/mod.rs:1']), ({'v': 2}, True))
        self.assertEqual(self.C.resolve_version(tpl, []), (None, False))
        one = {'crate': 'hashbrown', 'versions': {'0.16.1': {'v': 2}}, 'version_from_location_only': True}
        self.assertEqual(self.C.resolve_version(one, ['/x/z_vendor/hashbrown-0.15.2/a.rs:1']), (None, False))
        self.assertEqual(self.C.resolve_version(one, ['/x/z_vendor/hashbrown-0.16.1/a.rs:1']), ({'v': 2}, True))
        self.assertEqual(self.C.resolve_version(tpl, ['/x/z_vendor/hashbrown-0.15.2/a.rs:1',
                                                      '/x/z_vendor/hashbrown-0.16.1/a.rs:1']), (None, False))
        for r in self.doc['records']:
            if r['version_resolved_by_location']:
                self.assertEqual(self.C.location_versions(r['crate'], r['locations']), {r['crate_version']}, r['id'])

    def test_sysroot_shared_crates_need_vendor_location(self):
        # Audit B3/S6: std ships its own hashbrown/memchr/libc; only z_vendor-located sites are vendored.
        shared = self.C.sysroot_crates()
        self.assertTrue({'hashbrown', 'memchr', 'libc'} <= shared)
        for r in self.doc['records']:
            if r['crate'] in shared:
                self.assertTrue(self.C.has_crate_location(r['crate'], r['locations']), r['id'])
        self.assertFalse(self.C.has_crate_location('serde', ['/x/z_vendor/serde_json/src/de.rs:1']))
        self.assertTrue(self.C.has_crate_location('serde_json', ['/x/z_vendor/serde_json/src/de.rs:1']))

    def test_first_party_attribution_rejected(self):
        doc = copy.deepcopy(self.doc)
        del doc['windows'][0]['dependency']
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)


if __name__ == '__main__':
    unittest.main()
