"""Verification and adversarial negative controls for RE-002-node115-rust-tls-runtime-census."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-tls-runtime-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('rust_tls_runtime_census_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustTlsRuntimeCensus115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_and_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-tls-runtime-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'peer-overlap-replay.md', 'rt_cli_regex_par_crypto/Cargo.lock', 'rt_cli_regex_par_crypto/Cargo.toml', 'rt_cli_regex_par_crypto/src/main.rs', 'rt_deep_thinlto/Cargo.lock', 'rt_deep_thinlto/Cargo.toml', 'rt_deep_thinlto/src/main.rs', 'rt_http_h2_tls/Cargo.lock', 'rt_http_h2_tls/Cargo.toml', 'rt_http_h2_tls/src/main.rs', 'rt_rlib_tls_ovf/Cargo.lock', 'rt_rlib_tls_ovf/Cargo.toml', 'rt_rlib_tls_ovf/src/lib.rs', 'rt_sys_alt/Cargo.lock', 'rt_sys_alt/Cargo.toml', 'rt_sys_alt/src/main.rs', 'rt_tokio_tls_net/Cargo.lock', 'rt_tokio_tls_net/Cargo.toml', 'rt_tokio_tls_net/src/main.rs'])
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(entries), 23)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f'missing manifest file {rel}')
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_summary_attribution_and_permissive_licenses(self):
        sm = self.census['summary']
        self.assertEqual(sm['total_windows'], 300)
        self.assertEqual(sm['total_bytes'], 164115)
        self.assertEqual(sm['tls_relaxed_windows'], 121)
        self.assertEqual(sm['tls_relaxed_bytes'], 83344)
        self.assertEqual(sm['tls_relaxation_sites'], 164)
        self.assertEqual(sm['crates_matched'], 26)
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
        self.assertCountEqual(
            [(w['start'], w['end'], w['target_body_sha256']) for w in reg_rows],
            [(r['start'], r['end'], r['target_body_sha256']) for r in self.census['records']],
        )
        cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
        rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
        self.assertEqual((len(rows), sum(r['bytes'] for r in rows)), (300, 164115))
        self.assertTrue(all('dependency' in r for r in rows))
        self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_write_sampling_recomparison_and_corruptions(self):
        peer = PACKET.parent / self.mod.WRITE_SAMPLING_PEER
        packet = json.loads((peer / 'records.json').read_text())
        row = next(r for r in packet['records'] if r['start'] == 0x47837f0)
        owned = self.mod.owned_bodies(ROOT, self.mod.WINDOW_PREFIX)
        source = bytes.fromhex((peer / 'rebuilt.hex').read_text())[1007:1138]
        data = (ROOT / self.mod.TARGET).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.mod.NODE115_SHA256)
        text = next(s for s in self.mod.sections(data) if s['name'] == '.text')
        off = text['offset'] + row['start'] - text['address']
        target = data[off:off + 131]
        check = self.mod.write_sampling_recomparison
        self.assertTrue(check(owned, packet, row, source, target))
        # Neither a stale observation nor an altered source/target (including
        # a masked byte) may turn into an ignored overlap.
        for side in ('source', 'target'):
            for offset in range(131):
                with self.subTest(side=side, offset=offset):
                    mutated = bytearray(source if side == 'source' else target)
                    mutated[offset] ^= 1
                    self.assertFalse(check(owned, packet, row,
                                           bytes(mutated) if side == 'source' else source,
                                           bytes(mutated) if side == 'target' else target))
        for key, value in [('start', row['start'] + 1), ('end', row['end'] - 1),
                           ('source_offset', 0), ('source_body_sha256', '0' * 64),
                           ('target_body_sha256', '0' * 64), ('id', 'new-credit'),
                           ('relocations', []), ('comparison', {'relocation_qualified': True})]:
            with self.subTest(field=key):
                bad = copy.deepcopy(row)
                bad[key] = value
                self.assertFalse(check(owned, packet, bad, source, target))
        self.assertFalse(check(owned, dict(packet, target_sha256='0' * 64), row, source, target))
        self.assertFalse(check({}, packet, row, source, target))
        for key, value in [('id', 'another-owner'), ('target', 'other-target'),
                           ('end', row['end'] - 1), ('target_body_sha256', '0' * 64)]:
            with self.subTest(owner_field=key):
                bad = copy.deepcopy(owned)
                bad[(row['start'], row['end'])][key] = value
                self.assertFalse(check(bad, packet, row, source, target))
        self.assertFalse(check(owned, packet, row, source[:-1], target))
        self.assertFalse(check(owned, packet, row, source, target[:-1]))

    def test_negative_controls_symbol_and_license_gates(self):
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN16rt_tokio_tls_net4main17h0000000000000000E'))
        self.assertIsNone(self.mod.extract_defining_crate_ident('_ZN14rt_http_h2_tls4main17h0000000000000000E'))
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

        # 1. Unmasked byte flip on a non-TLS record fails relocation_qualified
        plain = next(r for r in self.census['records'] if not r['tls_relaxed'])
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
        bad_reg[goff - 1] ^= 0x01  # change destination register in relaxed mov/add/lea
        with self.assertRaises(ValueError):
            byte_progress.compare(gsrc, bytes(bad_reg), got_rec['relocations'])

        # 3. TLSGD (kind 19) tampering: missing paired PLT32 or LE/IE swap must raise ValueError
        gd_rec = next(
            r for r in self.census['records']
            if any(rel.get('relaxation') == 'tlsgd-gd-le' for rel in r['relocations'])
        )
        dn = gd_rec['end'] - gd_rec['start']
        dsrc = bodies[gd_rec['source_offset']:gd_rec['source_offset'] + dn]
        dtgt = target_slice(gd_rec)
        self.assertTrue(byte_progress.compare(dsrc, dtgt, gd_rec['relocations'])['relocation_qualified'])

        gd_idx = next(i for i, rel in enumerate(gd_rec['relocations']) if rel.get('relaxation') == 'tlsgd-gd-le')
        gd_off = gd_rec['relocations'][gd_idx]['offset']
        no_plt = [copy.deepcopy(r) for r in gd_rec['relocations'] if not (r['kind'] == 4 and r['offset'] == gd_off + 8)]
        with self.assertRaises(ValueError):
            byte_progress.compare(dsrc, dtgt, no_plt)

        swap_ie = copy.deepcopy(gd_rec['relocations'])
        swap_ie[gd_idx]['relaxation'] = 'tlsgd-gd-ie'
        with self.assertRaises(ValueError):
            byte_progress.compare(dsrc, dtgt, swap_ie)


if __name__ == '__main__':
    unittest.main()
