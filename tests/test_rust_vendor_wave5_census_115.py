"""Verification and adversarial negative controls for RE-002-node115-rust-vendor-wave5-census."""
import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-vendor-wave5-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import peer_comparisons  # noqa: E402
import verify_packets  # noqa: E402

EXPECTED = [('RE-006-node115-btree-helper-byte-matches', '0x1cc54f0', '0x1cc586f')]


def _load():
    spec = importlib.util.spec_from_file_location('rust_vendor_wave5_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustVendorWave5Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_only_repeated_bodies_or_explicit_failures_are_references(self):
        owner = dict(start=100, end=114, target='node115', id='owner-1',
                     target_body_sha256='f' * 64, source={'body_sha256': 'd' * 64})
        packet = dict(target_sha256=peer_comparisons.NODE115)
        owned = peer_comparisons.owned_bodies(ROOT, 'owner-', {'windows': [owner]})
        check = peer_comparisons.repeats_body
        good = dict(start=100, end=114, target_body_sha256='f' * 64,
                    source_body_sha256='d' * 64, source_size=14,
                    comparison=dict(bytes=14, relocation_qualified=True))
        failed = dict(good, source_body_sha256='e' * 64, comparison=dict(
            bytes=14, relocation_qualified=False, non_relocation_difference_offsets=[8]))
        self.assertTrue(check(owned, packet, good))
        self.assertTrue(check(owned, packet, dict(good, comparison=None, source_size=12)))
        self.assertTrue(check(owned, packet, failed))
        self.assertFalse(check(owned, {}, failed))
        self.assertFalse(check({}, packet, failed))
        for change in (dict(id='second'), dict(end=115), dict(source_length=14),
                       dict(target_body_sha256='c' * 64), dict(source_body_sha256='e' * 64),
                       dict(comparison=None), dict(source_size=12),
                       dict(comparison=dict(failed['comparison'], non_relocation_difference_offsets=[])),
                       dict(comparison=dict(failed['comparison'], non_relocation_difference_offsets=[14]))):
            with self.subTest(change=change):
                self.assertFalse(check(owned, packet, dict(good, **change)))

    def test_repeated_unlinked_body_must_belong_to_the_same_window(self):
        owner = dict(start=100, end=114, id='owner-1', target='node115',
                     target_body_sha256='f' * 64, source={'body_sha256': 'f' * 64})
        packet = dict(target_sha256=peer_comparisons.NODE115)
        row = dict(start=100, end=114, target_body_sha256='f' * 64,
                   source_body_sha256='d' * 64, source_size=14,
                   comparison=dict(bytes=14, relocation_qualified=True))
        prior = dict(source={'body_sha256': 'd' * 64})
        def repeated(candidate):
            owned = {(100, 114): dict(owner, prior_candidate=candidate)}
            return peer_comparisons.repeats_body(owned, packet, row)

        self.assertTrue(repeated(prior))
        self.assertTrue(repeated(dict(owner, **prior)))
        for change in (dict(id='other'), dict(start=99), dict(end=115),
                       dict(target_body_sha256='e' * 64), dict(source={'body_sha256': 'c' * 64})):
            with self.subTest(change=change):
                self.assertFalse(repeated(dict(prior, **change)))

    def test_packet_verifies_and_manifest_sha256(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-vendor-wave5-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w5_alloc_collections/Cargo.lock', 'w5_alloc_collections/Cargo.toml', 'w5_alloc_collections/src/main.rs', 'w5_cli_chrono_rayon_rdb/Cargo.lock', 'w5_cli_chrono_rayon_rdb/Cargo.toml', 'w5_cli_chrono_rayon_rdb/src/main.rs', 'w5_evm_alloy_revm41/Cargo.lock', 'w5_evm_alloy_revm41/Cargo.toml', 'w5_evm_alloy_revm41/src/main.rs', 'w5_http_h2_tokio_rpc/Cargo.lock', 'w5_http_h2_tokio_rpc/Cargo.toml', 'w5_http_h2_tokio_rpc/src/main.rs', 'w5_nested_collections_2/Cargo.lock', 'w5_nested_collections_2/Cargo.toml', 'w5_nested_collections_2/src/main.rs', 'w5_rlib_exact/Cargo.lock', 'w5_rlib_exact/Cargo.toml', 'w5_rlib_exact/src/lib.rs'])
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(entries), 23)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f'missing manifest file {rel}')
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_summary_attribution_and_permissive_licenses(self):
        sm = self.census['summary']
        self.assertEqual(sm['total_windows'], 292)
        self.assertEqual(sm['total_bytes'], 308000)
        self.assertEqual(sm['tls_relaxed_windows'], 14)
        self.assertEqual(sm['tls_relaxed_bytes'], 7832)
        self.assertEqual(sm['tls_relaxation_sites'], 19)
        self.assertEqual(sm['crates_matched'], 23)
        self.assertEqual(set(self.census['lock_packages']), set(self.licenses))
        for pkg, lic in self.licenses.items():
            self.assertTrue(self.mod.is_permissive_license(lic), f'non-permissive license {pkg}: {lic}')
        for rec in self.census['records']:
            self.assertFalse(rec['native'])
            self.assertIn(rec['dependency'], self.mod.ALLOWED_DEPS)

    def test_disjoint_from_registry_and_siblings_or_registered(self):
        bw = byte_progress.load_registry(ROOT)
        other = [
            (w['start'], w['end'])
            for w in bw['windows']
            if w['target'] == 'node115' and not w['id'].startswith(self.mod.WINDOW_PREFIX)
        ]
        peers = self.mod.collect_peer_intervals()
        # RE-006 separately compiled this allocator method and recorded
        # its destinations. It has no second owner in the registry.
        p = PACKET.parent / 'RE-006-node115-btree-helper-byte-matches' / 'records.json'
        peer = json.loads(p.read_bytes())
        self.assertEqual(peer['target_sha256'], bw['targets']['node115']['sha256'])
        start = 0x1cc54f0
        row, = [w for w in bw['windows'] if w['target'] == 'node115' and w['start'] == start]
        self.assertEqual(row['id'], 'node115-rust-vendor-w5-rust-alloc-1cc54f0')
        original, = [w for w in self.census['records'] if w['start'] == start]
        dup, = [w for w in peer['windows'] if int(w['start'], 16) == start]
        self.assertEqual(dup['compiled_symbol'].split('17h')[0], original['symbol'].split('17h')[0])
        self.assertEqual(int(dup['end'], 16), row['end'])
        self.assertEqual((dup['size'], dup['relocations'], dup['masked_bytes']), (895, 15, 60))
        self.assertEqual(dup['sha256'], row['target_body_sha256'])
        link = row['source']
        off = link['offset']
        body = (ROOT / link['path']).read_bytes()[off:off+dup['size']]
        self.assertEqual(hashlib.sha256(body).hexdigest(), dup['sha256'])
        self.assertEqual(len(original['relocations']), dup['relocations'])
        destinations = set()
        for field in original['relocations']:
            i = field['offset']
            disp = int.from_bytes(body[i:i + 4], 'little', signed=True)
            destinations.add(hex(start + i + disp - field['addend']))
        self.assertEqual(destinations, set(dup['resolved_targets']))
        # The collector already accounts for this exact RE-006 overlap.
        owned = peer_comparisons.owned_bodies(ROOT, self.mod.WINDOW_PREFIX, bw)
        listed = peer_comparisons.corroborated_rows(ROOT, owned)
        self.assertEqual(listed[(p.parent.name, start, row['end'])], row)
        self.assertNotIn((start, row['end']), peers)
        other.extend(peers)
        merged, starts = self.mod._build_merged(other)
        for rec in self.census['records']:
            self.assertFalse(
                self.mod._overlaps(merged, starts, rec['start'], rec['end']),
                f"overlap at {hex(rec['start'])}",
            )
        reg_rows = [w for w in bw['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        if reg_rows:
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
            rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
            self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (292, 308000))
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_peer_comparison_still_reserves_a_disassembled_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            peer = root / 'research/work-items/peer'
            peer.mkdir(parents=True)
            start, end = 0x4c93920, 0x4c93a7c
            listing = {'start': start, 'end': end, 'fde': hex(start),
                       'sha256': 'a' * 64, 'rows': []}
            records = peer / 'records.json'
            with patch.object(self.mod, 'ROOT', root):
                records.write_text(json.dumps({'windows': [listing]}))
                self.assertEqual(self.mod.collect_peer_intervals(), [])
                comparison = dict(listing, source_body_sha256='b' * 64)
                records.write_text(json.dumps({'windows': [listing, comparison]}))
                self.assertEqual(self.mod.collect_peer_intervals(), [(start, end)])

    def test_listed_btree_corroboration_is_not_a_second_claim(self):
        # RE-006-node115-btree-registry-overlap lists BTreeMap rows with the
        # same extent as an owned window; only those, with its target body, pass.
        owned = peer_comparisons.owned_bodies(ROOT, self.mod.WINDOW_PREFIX)
        accepted = peer_comparisons.corroborated_rows(ROOT, owned)
        self.assertEqual(sorted((w, hex(s), hex(e)) for w, s, e in accepted), EXPECTED)
        start, end = 0x1cc54f0, 0x1cc586f
        owner = dict(id=self.mod.WINDOW_PREFIX + 'rust-alloc-1cc54f0', target='node115',
                     start=start, end=end, target_body_sha256='b' * 64)
        row = dict(start=hex(start), end=hex(end), size=end - start, sha256='b' * 64)
        listed = dict(start=hex(start), end=hex(end), size=end - start, registered_exact=[owner['id']])
        helper = 'RE-006-node115-btree-helper-byte-matches'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / peer_comparisons.OVERLAP).parent.mkdir(parents=True)
            (root / 'research/work-items' / helper).mkdir()

            def reserved(peer_row, listing, held, item=helper):
                (root / 'research/work-items' / helper / 'records.json').write_text(
                    json.dumps({'windows': [peer_row]}))
                (root / peer_comparisons.OVERLAP).write_text(json.dumps(
                    {'registry': 'research/byte-windows.json', 'registry_node115_windows': 1,
                     'packets': [{'work_item': item, 'rows': [listing]}]}))
                with patch.object(self.mod, 'ROOT', root), \
                        patch.object(self.mod, 'owned_bodies', lambda *_: held):
                    return self.mod.collect_peer_intervals()

            self.assertEqual(reserved(row, listed, {(start, end): owner}), [])
            for peer_row, listing, held, item in (
                    (dict(row, sha256='c' * 64), listed, {(start, end): owner}, helper),
                    (row, dict(listed, registered_exact=['other']), {(start, end): owner}, helper),
                    (row, listed, {(start, end): owner}, 'RE-006-node115-btree-search-byte-matches'),
                    (row, listed, {(start, end + 1): owner}, helper),
                    (row, listed, {}, helper)):
                with self.subTest(row=peer_row, listing=listing, held=held, item=item):
                    self.assertEqual(reserved(peer_row, listing, held, item), [(start, end)])

    def test_negative_controls_symbol_and_license_gates(self):
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN23w5_cli_chrono_rayon_rdb4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN20w5_alloc_collections4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_RNvCs1234_7___rustc18___rust_start_panic'))
        self.assertFalse(self.mod.is_permissive_license('GPL-3.0-only'))
        self.assertFalse(self.mod.is_permissive_license('AGPL-3.0-or-later'))
        self.assertFalse(self.mod.is_permissive_license('LGPL-2.1'))

    def test_negative_controls_unmasked_mutation_and_tls_relaxation_tamper(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        data = (ROOT / self.mod.TARGET).read_bytes()
        text = next(s for s in self.mod.sections(data) if s['name'] == '.text')

        def target_slice(rec):
            off = text['offset'] + rec['start'] - text['address']
            return data[off:off + (rec['end'] - rec['start'])]

        # 1. Unmasked byte flip on the 23 KB clap FDE fails relocation_qualified
        plain = max((r for r in self.census['records'] if not r['tls_relaxed']), key=lambda r: r['end'] - r['start'])
        n = plain['end'] - plain['start']
        src = bodies[plain['source_offset']:plain['source_offset'] + n]
        tgt = target_slice(plain)
        masked = set()
        for rel in plain['relocations']:
            masked.update(range(rel['offset'], rel['offset'] + rel['width']))
        idx = next(k for k in range(n) if k not in masked)
        mut = bytearray(tgt)
        mut[idx] ^= 0xff
        self.assertFalse(byte_progress.compare(src, bytes(mut), plain['relocations'])['relocation_qualified'])

        # 2. GOTTPOFF (kind 22) tampering: missing relaxation, wrong mode, or wrong register must raise ValueError
        got_rec = next(
            r for r in self.census['records']
            if any(rel.get('relaxation') == 'gottpoff-ie-le' for rel in r['relocations'])
        )
        gn = got_rec['end'] - got_rec['start']
        gsrc = bodies[got_rec['source_offset']:got_rec['source_offset'] + gn]
        gtgt = target_slice(got_rec)
        self.assertTrue(byte_progress.compare(gsrc, gtgt, got_rec['relocations'])['relocation_qualified'])

        no_rel = copy.deepcopy(got_rec['relocations'])
        g_idx = next(i for i, rel in enumerate(no_rel) if rel.get('relaxation') == 'gottpoff-ie-le')
        del no_rel[g_idx]['relaxation']
        with self.assertRaises(ValueError):
            byte_progress.compare(gsrc, gtgt, no_rel)

        wrong_mode = copy.deepcopy(got_rec['relocations'])
        wrong_mode[g_idx]['relaxation'] = 'tlsgd-gd-le'
        with self.assertRaises(ValueError):
            byte_progress.compare(gsrc, gtgt, wrong_mode)

        bad_reg = bytearray(gtgt)
        goff = got_rec['relocations'][g_idx]['offset']
        bad_reg[goff - 1] ^= 0x01
        with self.assertRaises(ValueError):
            byte_progress.compare(gsrc, bytes(bad_reg), got_rec['relocations'])


if __name__ == '__main__':
    unittest.main()
