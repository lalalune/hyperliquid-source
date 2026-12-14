"""Tests for RE-002-node115-concrete-crates-wave17-census."""
import hashlib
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

PACKET = ROOT / 'research/work-items/RE-002-node115-concrete-crates-wave17-census'
if not PACKET.is_dir():
    PACKET = ROOT / 'work/scratch/wave17-concrete-crates/RE-002-node115-concrete-crates-wave17-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def load_census_module():
    spec = importlib.util.spec_from_file_location('w17_conc_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestConcreteCratesWave17Census115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census_module()
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.text, cls.rodata, cls.datarelro, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_driver_placement_needs_the_same_body_and_pinned_file(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            report = root / 'research/work-items/driver/linked-comparison.json'
            report.parent.mkdir(parents=True)
            path = str(report.relative_to(root))
            digest = '1' * 64
            record = dict(id=self.mod.WINDOW_PREFIX + '5cef5a0', start=0x5cef5a0,
                          end=0x5cef6c5, sha256=digest)
            row = dict(record, target='node115', evidence=path, source={'body_sha256': digest},
                       target_body_sha256=digest, prior_candidate={'source': {}})

            def scan(extra, *, pinned=True):
                report.write_text(json.dumps({'records': [{**record, **extra}]}))
                sha = hashlib.sha256(report.read_bytes()).hexdigest()
                db = {'windows': [row], 'evidence_sha256': {path: sha if pinned else '0' * 64}}
                (root / 'research/byte-windows.json').write_text(json.dumps(db))
                return self.mod.load_occupied_intervals()

            self.assertEqual(scan({}), [])
            self.assertTrue(scan({}, pinned=False))
            for change in [{'id': 'other'}, {'end': record['end'] + 1},
                           {'start': record['start'] - 1}, {'sha256': '2' * 64}]:
                with self.subTest(change=change):
                    self.assertTrue(scan(change))

    def test_verify_packet_end_to_end(self):
        self.mod.verify(rebuild=False)
        self.assertEqual(self.doc['window_count'], len(self.doc['windows']))
        self.assertGreater(self.doc['window_count'], 0)
        self.assertEqual(self.doc['component'], 'foundation')
        self.assertTrue(all(w['dependency'].startswith('vendored-crates:') for w in self.doc['windows']))
        self.assertTrue(all(w['component'] == 'foundation' for w in self.doc['windows']))

    def test_manifest_and_licenses(self):
        manifest = PACKET / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 11)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f'Missing manifest file: {rel}')
            self.assertEqual(self.mod.sha(p.read_bytes()), digest, f'SHA mismatch: {rel}')
        licenses = json.loads((PACKET / 'licenses.json').read_text())
        self.assertGreaterEqual(len(licenses), 10)

    def test_harness_forbid_unsafe_and_zero_drop_glue(self):
        for rel in ('harness/lib_w17/src/lib.rs', 'harness/bin_w17/src/main.rs'):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)
        self.assertTrue(all('drop_in_place' not in w['source_symbol'] for w in self.doc['windows']))
        self.assertTrue(all(not w['source_symbol'].startswith(('_ZN15hl_w17_conc_lib', '_ZN15hl_w17_conc_bin')) for w in self.doc['windows']))

    def test_negative_controls_rejected(self):
        w = next((x for x in self.doc['windows'] if x['locations']), self.doc['windows'][0])
        s, e = w['start'], w['end']
        body = self.bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        rels = w['relocations']
        t_va, t_off = self.text['address'], self.text['offset']
        tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]

        masked = {k for r in rels for k in range(r['offset'], r['offset'] + r['width'])}
        flip_i = next(i for i in range(len(body)) if i not in masked)
        bad_body = bytearray(body)
        bad_body[flip_i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad_body), tgt, rels)['relocation_qualified'])
        self.assertNotEqual(self.fde_by_start.get(s), e - 1)
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr42drop_in_place$LT$tokio..runtime$GT$17h1234E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN15hl_w17_conc_lib7run_all17h1234E'))

        if w['locations']:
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
