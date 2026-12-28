"""Verification and adversarial negative controls for RE-002-node115-rust-vendor-wave8-census."""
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
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-vendor-wave8-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import peer_comparisons  # noqa: E402
import verify_packets  # noqa: E402

EXPECTED = [
    ('RE-006-node115-btree-helper-byte-matches', '0x1cba540', '0x1cba844'),
    ('RE-006-node115-btree-helper-byte-matches', '0x1d62a20', '0x1d62cad'),
    ('RE-006-node115-btree-helper-byte-matches', '0x1d63370', '0x1d635fd'),
    ('RE-006-node115-btree-helper-byte-matches', '0x4c92630', '0x4c92934'),
    ('RE-006-node115-btree-helper-byte-matches', '0x4d31c60', '0x4d31eed'),
    ('RE-006-node115-btree-search-byte-matches', '0x35bd8a0', '0x35bd932'),
]


def _load():
    spec = importlib.util.spec_from_file_location('rust_vendor_wave8_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustVendorWave8Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_and_manifest_sha256(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-vendor-wave8-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w8a_sort_grid/Cargo.lock', 'w8a_sort_grid/Cargo.toml', 'w8a_sort_grid/src/main.rs', 'w8b_btree_layout_copy/Cargo.lock', 'w8b_btree_layout_copy/Cargo.toml', 'w8b_btree_layout_copy/src/main.rs', 'w8c_btree_layout_drop_and_deque/Cargo.lock', 'w8c_btree_layout_drop_and_deque/Cargo.toml', 'w8c_btree_layout_drop_and_deque/src/main.rs', 'w8d_hashbrown_indexmap_foldhash/Cargo.lock', 'w8d_hashbrown_indexmap_foldhash/Cargo.toml', 'w8d_hashbrown_indexmap_foldhash/src/main.rs', 'w8e_btree_from_iter_mega/Cargo.lock', 'w8e_btree_from_iter_mega/Cargo.toml', 'w8e_btree_from_iter_mega/src/main.rs'])
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(entries), 20)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f'missing manifest file {rel}')
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_summary_attribution_and_permissive_licenses(self):
        sm = self.census['summary']
        self.assertEqual(sm['total_windows'], 290)
        self.assertEqual(sm['total_bytes'], 238644)
        self.assertEqual(sm['tls_relaxed_windows'], 0)
        self.assertEqual(sm['tls_relaxed_bytes'], 0)
        self.assertEqual(sm['tls_relaxation_sites'], 0)
        self.assertEqual(sm['raw_equal_windows'], 14)
        self.assertEqual(sm['crates_matched'], 3)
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
        other.extend(self.mod.collect_peer_intervals())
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
            self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (290, 238644))
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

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
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN21w8b_btree_layout_copy4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN24w8e_btree_from_iter_mega4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_RNvCs1234_7___rustc18___rust_start_panic'))
        self.assertFalse(self.mod.is_permissive_license('GPL-3.0-only'))
        self.assertFalse(self.mod.is_permissive_license('AGPL-3.0-or-later'))
        self.assertFalse(self.mod.is_permissive_license('LGPL-2.1'))

    def test_negative_controls_unmasked_mutation_and_reloc_tamper(self):
        bodies = (PACKET / 'bodies.bin').read_bytes()
        data = (ROOT / self.mod.TARGET).read_bytes()
        text = next(s for s in self.mod.sections(data) if s['name'] == '.text')

        def target_slice(rec):
            off = text['offset'] + rec['start'] - text['address']
            return data[off:off + (rec['end'] - rec['start'])]

        # 1. Unmasked byte flip on largest FDE (3,266 B btree::node) fails relocation_qualified
        largest = max(self.census['records'], key=lambda r: r['end'] - r['start'])
        n = largest['end'] - largest['start']
        src = bodies[largest['source_offset']:largest['source_offset'] + n]
        tgt = target_slice(largest)
        self.assertTrue(byte_progress.compare(src, tgt, largest['relocations'])['relocation_qualified'])
        masked = set()
        for rel in largest['relocations']:
            masked.update(range(rel['offset'], rel['offset'] + rel['width']))
        idx = next(k for k in range(n) if k not in masked)
        mut = bytearray(tgt)
        mut[idx] ^= 0xff
        self.assertFalse(byte_progress.compare(src, bytes(mut), largest['relocations'])['relocation_qualified'])

        # 2. Removing a differing relocation entry must fail relocation_qualified
        rel_rec = next(r for r in self.census['records'] if not r['raw_equal'] and r['relocations'])
        rn = rel_rec['end'] - rel_rec['start']
        rsrc = bodies[rel_rec['source_offset']:rel_rec['source_offset'] + rn]
        rtgt = target_slice(rel_rec)
        diff_rel_idx = next(
            i for i, rel in enumerate(rel_rec['relocations'])
            if rsrc[rel['offset']:rel['offset'] + rel['width']] != rtgt[rel['offset']:rel['offset'] + rel['width']]
        )
        dropped = copy.deepcopy(rel_rec['relocations'])
        del dropped[diff_rel_idx]
        self.assertFalse(byte_progress.compare(rsrc, rtgt, dropped)['relocation_qualified'])

        # 3. Unmasked byte flip on a raw-equal FDE fails both raw_equal and relocation_qualified
        raw_rec = next(r for r in self.census['records'] if r['raw_equal'])
        wn = raw_rec['end'] - raw_rec['start']
        wsrc = bodies[raw_rec['source_offset']:raw_rec['source_offset'] + wn]
        wtgt = target_slice(raw_rec)
        wmasked = set()
        for rel in raw_rec['relocations']:
            wmasked.update(range(rel['offset'], rel['offset'] + rel['width']))
        widx = next(k for k in range(wn) if k not in wmasked)
        wmut = bytearray(wtgt)
        wmut[widx] ^= 0x01
        wcmp = byte_progress.compare(wsrc, bytes(wmut), raw_rec['relocations'])
        self.assertFalse(wcmp['raw_equal'])
        self.assertFalse(wcmp['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
