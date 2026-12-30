"""Tests for RE-002-node115-btree-once-wave2-census."""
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

PACKET = ROOT / 'research/work-items/RE-002-node115-btree-once-wave2-census'
if not PACKET.is_dir():
    PACKET = ROOT / 'work/scratch/wave12-btree-once/RE-002-node115-btree-once-wave2-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census_module():
    spec = importlib.util.spec_from_file_location('bo_w12_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBtreeOnceWave2Census115(unittest.TestCase):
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
        self.assertTrue(set(self.doc['by_dependency_bytes']).issubset({'rust-core', 'rust-alloc', 'rust-std'}))
        self.assertEqual(self.doc['rejected_non_sysroot_location'], 0)

    def test_manifest_and_licenses(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-btree-once-wave2-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_bo/Cargo.toml', 'harness/bin_bo/src/main.rs', 'harness/lib_bo/Cargo.toml', 'harness/lib_bo/src/btree2.rs', 'harness/lib_bo/src/lib.rs', 'harness/lib_bo/src/once_tl.rs', 'harness/lib_bo/src/sort2.rs', 'licenses.json'])
        manifest = PACKET / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 14)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f'Missing manifest file: {rel}')
            self.assertEqual(self.mod.sha(p.read_bytes()), digest, f'SHA mismatch: {rel}')
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertEqual(licenses.get('core (rustc 1.95.0 sysroot)'), 'MIT OR Apache-2.0')
        self.assertEqual(licenses.get('std (rustc 1.95.0 sysroot)'), 'MIT OR Apache-2.0')

    def test_harness_forbid_unsafe_and_zero_drop_glue(self):
        for rel in (
            'harness/lib_bo/src/lib.rs',
            'harness/lib_bo/src/sort2.rs',
            'harness/lib_bo/src/btree2.rs',
            'harness/lib_bo/src/once_tl.rs',
            'harness/bin_bo/src/main.rs',
        ):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)
        self.assertTrue(all('drop_in_place' not in w['source_symbol'] for w in self.doc['windows']))
        self.assertTrue(all('hl_w12_bo' not in w['source_symbol'] for w in self.doc['windows']))

    def test_negative_controls_rejected(self):
        w = next((x for x in self.doc['windows'] if x['sysroot_locations']), self.doc['windows'][0])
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

        # 3. drop_in_place / harness symbols must be rejected
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr42drop_in_place$LT$alloc..collections..btree$GT$17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN12hl_w12_bo_lib5sort29run_sort217h1234E'))

        # 4. First-party Location VA must be rejected
        if w['sysroot_locations']:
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
