"""Tests for RE-002-node115-concrete-crates-wave17-census."""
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

    def test_tokio_link_repeats_only_a_pinned_window(self):
        import hashlib
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            path = 'research/work-items/RE-002-node115-tokio-driver-link/linked-comparison.json'
            peer = root / path
            peer.parent.mkdir(parents=True)
            record = dict(id=self.mod.WINDOW_PREFIX + '5cef5a0', start=0x5cef5a0,
                          end=0x5cef6c5, sha256='a' * 64)
            row = dict(record, target='node115', target_body_sha256=record['sha256'],
                       source={'body_sha256': record['sha256']}, evidence=path,
                       prior_candidate={'source': {'body_sha256': 'b' * 64}})

            def occupied(*, pinned=True, target=self.mod.TARGET_SHA256, sharded=True, **change):
                peer.write_text(json.dumps(dict(target_sha256=target, records=[dict(record, **change)])))
                digest = hashlib.sha256(peer.read_bytes()).hexdigest()
                registry = dict(schema_version=1, windows=[row], evidence_sha256={path: digest if pinned else '0' * 64})
                if sharded:
                    registry['shards'] = ['research/wave17.json']
                    (root / registry['shards'][0]).write_text(json.dumps(
                        dict(schema_version=1, windows=registry.pop('windows'))))
                (root / 'research/byte-windows.json').write_text(json.dumps(registry))
                return self.mod.load_occupied_intervals()

            self.assertFalse(occupied(sharded=False))
            self.assertFalse(occupied())
            for change in [dict(pinned=False), dict(target='0' * 64), dict(id='other'),
                           dict(start=record['start'] - 1), dict(end=record['end'] + 1),
                           dict(sha256='0' * 64)]:
                with self.subTest(change=change):
                    self.assertTrue(occupied(**change))

    def test_serializer_repeats_require_the_same_pinned_source(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            path = root / 'research/work-items/RE-010-alt-action-serializers/comparison.json'
            path.parent.mkdir(parents=True)
            bodies = path.with_name('bodies.bin')
            bodies.write_bytes(b'xyz')
            sha = self.mod.sha(b'yz')
            owner = dict(id=self.mod.WINDOW_PREFIX+'1000', start=4096, end=4098,
                         target='node115', target_body_sha256='a'*64, source={'body_sha256': sha})

            def overlaps(bad_pin=None, target=self.mod.TARGET_SHA256, **changes):
                row = dict(start=4096, end=4098, source_offset=1, source_body_sha256=sha)
                row.update(changes)
                path.write_text(json.dumps(dict(target_sha256=target, records=[row])))
                pins = {str(p.relative_to(root)): self.mod.sha(p.read_bytes()) if p != bad_pin else '0'*64
                        for p in (path, bodies)}
                registry = dict(schema_version=1, windows=[owner], evidence_sha256=pins)
                (root / 'research/byte-windows.json').write_text(json.dumps(registry))
                return self.mod.load_occupied_intervals()

            self.assertFalse(overlaps())
            for change in [dict(bad_pin=path), dict(bad_pin=bodies), dict(target='0'*64),
                           dict(start=4095), dict(source_offset=0), dict(source_offset=-1),
                           dict(source_offset=2), dict(source_body_sha256='0'*64), dict(id='other')]:
                with self.subTest(change=change):
                    self.assertTrue(overlaps(**change))

    def test_sibling_rebuild_of_own_body_is_not_a_claim(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        # Other sibling packets can list a linked or unlinked body for the same FDE.
        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            path = 'research/work-items/sibling/comparison.json'
            peer = root / path
            peer.parent.mkdir(parents=True)
            wid = self.mod.WINDOW_PREFIX + '24a57d0'
            start, end, linked, unlinked = 0x24a57d0, 0x24a5842, 'a' * 64, 'b' * 64
            prior = dict(id=wid, start=start, end=end, target_body_sha256=linked,
                         source={'body_sha256': unlinked})
            row = dict(id=wid, target='node115', start=start, end=end, target_body_sha256=linked,
                       source={'body_sha256': linked}, evidence=path, prior_candidate=prior)
            registry = dict(schema_version=1, windows=[row], evidence_sha256={path: '0' * 64})
            (root / 'research/byte-windows.json').write_text(json.dumps(registry))

            def occupied(target=self.mod.TARGET_SHA256, **change):
                record = dict(dict(start=start, end=end, source_body_sha256=unlinked), **change)
                peer.write_text(json.dumps(dict(target_sha256=target, records=[record])))
                return self.mod.load_occupied_intervals()

            self.assertFalse(occupied())
            self.assertFalse(occupied(source_body_sha256=linked))
            self.assertFalse(occupied(id=wid))
            for change in [dict(target='0' * 64), dict(source_body_sha256='0' * 64),
                           dict(source_body_sha256=None), dict(id='other'),
                           dict(start=start - 1), dict(end=end + 1)]:
                with self.subTest(change=change):
                    self.assertTrue(occupied(**change))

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
