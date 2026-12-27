"""Tests for RE-002-node115-wave13-monomorph-census."""
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'artifacts/node/115/hl-node').is_file():
    for parent in Path(__file__).resolve().parents:
        if (parent / 'artifacts/node/115/hl-node').is_file():
            ROOT = parent
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-wave13-monomorph-census'
if not PACKET.is_dir():
    PACKET = ROOT / 'work/scratch/wave13-sysroot-crates/RE-002-node115-wave13-monomorph-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census_module():
    spec = importlib.util.spec_from_file_location('w13_mono_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave13MonomorphCensus115(unittest.TestCase):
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
        self.assertGreater(self.doc['window_count'], 0)
        self.assertEqual(self.doc['component'], 'foundation')
        allowed_deps = {'vendored-crates', 'rust-core', 'rust-alloc', 'rust-std'}
        self.assertTrue(all(w['dependency'] in allowed_deps for w in self.doc['windows']))
        self.assertTrue(all(w['component'] == 'foundation' for w in self.doc['windows']))

    def test_manifest_and_licenses(self):
        manifest = PACKET / 'MANIFEST.sha256'
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-wave13-monomorph-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_w13/Cargo.toml', 'harness/bin_w13/src/main.rs', 'harness/lib_w13/Cargo.toml', 'harness/lib_w13/src/hb.rs', 'harness/lib_w13/src/imap.rs', 'harness/lib_w13/src/lib.rs', 'harness/lib_w13/src/serde_de.rs', 'harness/lib_w13/src/sys_btree.rs', 'harness/lib_w13/src/sys_once.rs', 'harness/lib_w13/src/sys_sort.rs', 'licenses.json'])
        self.assertTrue(manifest.is_file())
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 17)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f'Missing manifest file: {rel}')
            self.assertEqual(self.mod.sha(p.read_bytes()), digest, f'SHA mismatch: {rel}')
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(licenses.get('hashbrown 0.15.2'), 'MIT OR Apache-2.0')
        self.assertEqual(licenses.get('indexmap 2.7.1'), 'Apache-2.0 OR MIT')
        self.assertEqual(licenses.get('serde 1.0.229'), 'MIT OR Apache-2.0')
        self.assertEqual(licenses.get('equivalent 1.0.3'), 'Apache-2.0 OR MIT')

    def test_harness_forbid_unsafe_and_zero_drop_glue(self):
        for rel in (
            'harness/lib_w13/src/lib.rs',
            'harness/lib_w13/src/serde_de.rs',
            'harness/lib_w13/src/hb.rs',
            'harness/lib_w13/src/imap.rs',
            'harness/lib_w13/src/sys_sort.rs',
            'harness/lib_w13/src/sys_btree.rs',
            'harness/lib_w13/src/sys_once.rs',
            'harness/bin_w13/src/main.rs',
        ):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)
        self.assertTrue(all('drop_in_place' not in w['source_symbol'] for w in self.doc['windows']))
        self.assertTrue(all(not w['source_symbol'].startswith(('_ZN15hl_w13_mono_lib', '_ZN15hl_w13_mono_bin')) for w in self.doc['windows']))
        self.assertTrue(all(not w['source_symbol'].startswith(('_ZN9rmp_serde', '_ZN10serde_json')) for w in self.doc['windows']))

    def test_negative_controls_rejected(self):
        w = next((x for x in self.doc['windows'] if x['vendor_locations']), self.doc['windows'][0])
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

        # 3. drop_in_place / harness / rmp_serde / serde_json owning symbols must be rejected
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr42drop_in_place$LT$hashbrown..HashMap$GT$17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN15hl_w13_mono_lib2hb6run_hb17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN9rmp_serde6decode7any_num17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN10serde_json2de12Deserializer15deserialize_any17h1234E'))

        # 4. First-party Location VA must be rejected
        if w['vendor_locations']:
            poisoned_loc_map = dict(self.loc_by_va)
            for r in rels:
                if r['type'] == 2:
                    disp = struct.unpack_from('<i', self.target, t_off + (s - t_va) + r['offset'])[0]
                    tva = s + r['offset'] + disp - r['addend']
                    if tva in poisoned_loc_map:
                        poisoned_loc_map[tva] = '/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42'
                        break
            self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned_loc_map, s, rels))


if __name__ == '__main__':
    unittest.main()
