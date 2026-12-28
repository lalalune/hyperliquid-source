"""Verification and adversarial negative controls for RE-002-node115-rust-vendor-wave7-census."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-vendor-wave7-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rust_vendor_wave7_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustVendorWave7Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_and_manifest_sha256(self):
        self.mod.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-vendor-wave7-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w7_evm_alloy_revm_crypto/Cargo.lock', 'w7_evm_alloy_revm_crypto/Cargo.toml', 'w7_evm_alloy_revm_crypto/src/main.rs', 'w7_serde_json_rmp_exact/Cargo.lock', 'w7_serde_json_rmp_exact/Cargo.toml', 'w7_serde_json_rmp_exact/src/main.rs', 'w7_stdlib_sort_btree_deque/Cargo.lock', 'w7_stdlib_sort_btree_deque/Cargo.toml', 'w7_stdlib_sort_btree_deque/src/main.rs', 'w7_tokio_tower_openssl_net/Cargo.lock', 'w7_tokio_tower_openssl_net/Cargo.toml', 'w7_tokio_tower_openssl_net/src/main.rs', 'w7e_btree_sort_grid2/Cargo.lock', 'w7e_btree_sort_grid2/Cargo.toml', 'w7e_btree_sort_grid2/src/main.rs', 'w7f_std_once_tls_hash_vec/Cargo.lock', 'w7f_std_once_tls_hash_vec/Cargo.toml', 'w7f_std_once_tls_hash_vec/src/main.rs'])
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(entries), 23)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f'missing manifest file {rel}')
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_summary_attribution_and_permissive_licenses(self):
        sm = self.census['summary']
        self.assertEqual(sm['total_windows'], 260)
        self.assertEqual(sm['total_bytes'], 200012)
        self.assertEqual(sm['tls_relaxed_windows'], 0)
        self.assertEqual(sm['tls_relaxed_bytes'], 0)
        self.assertEqual(sm['tls_relaxation_sites'], 0)
        self.assertEqual(sm['raw_equal_windows'], 15)
        self.assertEqual(sm['crates_matched'], 10)
        self.assertEqual(set(self.census['lock_packages']), set(self.licenses))
        for pkg, lic in self.licenses.items():
            self.assertTrue(self.mod.is_permissive_license(lic), f'non-permissive license {pkg}: {lic}')
        for rec in self.census['records']:
            self.assertFalse(rec['native'])
            self.assertIn(rec['dependency'], self.mod.ALLOWED_DEPS)

    def test_disjoint_from_registry_and_siblings_or_registered(self):
        bw = json.loads((ROOT / 'research/byte-windows.json').read_text())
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
            self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (260, 200012))
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_symbol_and_license_gates(self):
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN26w7_stdlib_sort_btree_deque4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN23w7_serde_json_rmp_exact4main17h0000000000000000E'))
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

        # 1. Unmasked byte flip on largest FDE (2,886 B btree::node) fails relocation_qualified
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
