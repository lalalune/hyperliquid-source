"""Verification and adversarial negative controls for RE-002-node115-rust-vendor-wave6-census."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-vendor-wave6-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rust_vendor_wave6_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustVendorWave6Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_and_manifest_sha256(self):
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertEqual({rel for _, rel in entries}, {'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'README.md', 'w6_alloy_revm_deep/Cargo.lock', 'w6_alloy_revm_deep/Cargo.toml', 'w6_alloy_revm_deep/src/main.rs', 'w6_chrono_ruint_keccak_itoa/Cargo.lock', 'w6_chrono_ruint_keccak_itoa/Cargo.toml', 'w6_chrono_ruint_keccak_itoa/src/main.rs', 'w6_h2_hyper_tokio_exact/Cargo.lock', 'w6_h2_hyper_tokio_exact/Cargo.toml', 'w6_h2_hyper_tokio_exact/src/main.rs', 'w6_http_h2_hyper_axum_deep/Cargo.lock', 'w6_http_h2_hyper_axum_deep/Cargo.toml', 'w6_http_h2_hyper_axum_deep/src/main.rs', 'w6_log4rs_chrono_hyper16/Cargo.lock', 'w6_log4rs_chrono_hyper16/Cargo.toml', 'w6_log4rs_chrono_hyper16/src/main.rs', 'w6_rayon_hashbrown_indexmap_alloc/Cargo.lock', 'w6_rayon_hashbrown_indexmap_alloc/Cargo.toml', 'w6_rayon_hashbrown_indexmap_alloc/src/main.rs', 'w6_tokio_1531_deep/Cargo.lock', 'w6_tokio_1531_deep/Cargo.toml', 'w6_tokio_1531_deep/src/main.rs', 'w6_tokio_153/Cargo.lock', 'w6_tokio_153/Cargo.toml', 'w6_tokio_153/src/main.rs'})
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f'missing manifest file {rel}')
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_summary_attribution_and_permissive_licenses(self):
        sm = self.census['summary']
        self.assertEqual(sm['total_windows'], 240)
        self.assertEqual(sm['total_bytes'], 145845)
        self.assertEqual(sm['tls_relaxed_windows'], 29)
        self.assertEqual(sm['tls_relaxed_bytes'], 21383)
        self.assertEqual(sm['tls_relaxation_sites'], 32)
        self.assertEqual(sm['raw_equal_windows'], 3)
        self.assertEqual(sm['crates_matched'], 24)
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
        # Repeated peer experiments need actual source/target proof; they do not
        # add registry ownership or coverage. Keep the frozen census unchanged.
        spec = importlib.util.spec_from_file_location(
            'wave6_peer_proof', ROOT / 'research/work-items/'
            'RE-001-i3929-w14n30-wave6-peer-replay/replay.py')
        proof_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(proof_module)
        peer_intervals, proof = proof_module.collect_peer_intervals(self.mod, bw)
        proof_module.controls(proof)
        other.extend(peer_intervals)
        merged, starts = self.mod._build_merged(other)
        for rec in self.census['records']:
            self.assertFalse(
                self.mod._overlaps(merged, starts, rec['start'], rec['end']),
                f"overlap at {hex(rec['start'])}",
            )
        reg_rows = [w for w in bw['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        self.assertCountEqual(
            [(w['start'], w['end'], w['target_body_sha256']) for w in reg_rows],
            [(r['start'], r['end'], r['target_body_sha256']) for r in self.census['records']],
        )
        cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
        self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (240, 145845))
        self.assertTrue(all('dependency' in r for r in rows))
        self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_symbol_and_license_gates(self):
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN23w6_h2_hyper_tokio_exact4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN18w6_tokio_1531_deep4main17h0000000000000000E'))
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

        # 1. Unmasked byte flip on largest plain FDE (tokio multi_thread::worker::create) fails relocation_qualified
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

        # 2. GOTTPOFF (kind 22) tampering on tokio Builder::build (0x5cf9600): missing/wrong mode/wrong reg raises ValueError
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

        # 3. TLSGD (kind 19) tampering: missing relaxation or corrupted GD->LE sequence must raise ValueError
        gd_rec = next(
            r for r in self.census['records']
            if any(rel.get('relaxation') == 'tlsgd-gd-le' for rel in r['relocations'])
        )
        dn = gd_rec['end'] - gd_rec['start']
        dsrc = bodies[gd_rec['source_offset']:gd_rec['source_offset'] + dn]
        dtgt = target_slice(gd_rec)
        self.assertTrue(byte_progress.compare(dsrc, dtgt, gd_rec['relocations'])['relocation_qualified'])

        gd_no_rel = copy.deepcopy(gd_rec['relocations'])
        gd_idx = next(i for i, rel in enumerate(gd_no_rel) if rel.get('relaxation') == 'tlsgd-gd-le')
        del gd_no_rel[gd_idx]['relaxation']
        with self.assertRaises(ValueError):
            byte_progress.compare(dsrc, dtgt, gd_no_rel)

        gd_bad = bytearray(dtgt)
        gdoff = gd_rec['relocations'][gd_idx]['offset']
        gd_bad[gdoff - 4] ^= 0xff
        with self.assertRaises(ValueError):
            byte_progress.compare(dsrc, bytes(gd_bad), gd_rec['relocations'])


if __name__ == '__main__':
    unittest.main()
