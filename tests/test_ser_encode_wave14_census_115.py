"""Verification and negative controls for RE-002-node115-ser-encode-wave14-census."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not (ROOT / 'tools/byte_progress.py').is_file():
    for p in Path(__file__).resolve().parents:
        if (p / 'tools/byte_progress.py').is_file():
            ROOT = p
            break

PACKET = ROOT / 'research/work-items/RE-002-node115-ser-encode-wave14-census'
if not PACKET.is_dir():
    PACKET = Path(__file__).resolve().parents[1] / 'RE-002-node115-ser-encode-wave14-census'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('ser_encode_w14_115', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SerEncodeWave14Census115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.census = json.loads((PACKET / 'census.json').read_text())
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']

    def test_packet_verifies_manifest_and_forbid_unsafe(self):
        self.mod.verify()
        lines = [l for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for rel_src in ('harness/lib_ser/src/lib.rs', 'harness/bin_ser/src/main.rs'):
            src = (PACKET / rel_src).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

    def test_peer_row_repeats_own_window_only_with_the_same_body(self):
        repeats = self.mod.repeats_own_window
        mine = self.census['windows'][0]
        registered = dict(mine, target_body_sha256='2' * 64)
        body = mine['source_body_sha256']
        placed = dict(id=mine['id'], start=mine['start'], end=mine['end'],
                      unlinked_sha256=body, target_body_sha256='2' * 64)
        rebuilt = dict(start=mine['start'], end=mine['end'], source_body_sha256=body)
        self.assertTrue(repeats(placed, mine, registered))
        self.assertTrue(repeats(rebuilt, mine, registered))
        for row in (dict(placed, unlinked_sha256='3' * 64), dict(placed, id='another-window'),
                    dict(placed, target_body_sha256='4' * 64), dict(rebuilt, source_body_sha256='3' * 64),
                    dict(rebuilt, target_body_sha256='4' * 64), dict(rebuilt, id=mine['id'])):
            with self.subTest(row=row):
                self.assertFalse(repeats(row, mine, registered))
        self.assertFalse(repeats(placed, None, registered))
        self.assertFalse(repeats(placed, mine, None))
        self.assertFalse(repeats(placed, mine, dict(registered, id='another-window')))

    def test_relinked_row_requires_the_same_pinned_input(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as tmp, patch.object(self.mod, 'ROOT', Path(tmp)):
            root = Path(tmp)
            name = 'research/work-items/RE-002-node115-json-map-value-seeds-link/linked-comparison.json'
            file = root / name
            file.parent.mkdir(parents=True)
            row = dict(start=16, end=48, target='node115', target_body_sha256='2'*64,
                       id=self.mod.WINDOW_PREFIX+'10', source={'body_sha256': '2'*64}, evidence=name)
            prior = dict(row, source={'body_sha256': '1'*64})
            item = dict(id=row['id'], start=16, end=48, source_sha256='1'*64, sha256='2'*64)

            earlier = 'research/work-items/RE-002-i3929-vendor-wave3-peer-relocations/comparison.json'
            peer = root / earlier
            peer.parent.mkdir(parents=True)
            peer.write_text('{}')
            peer_pin = hashlib.sha256(peer.read_bytes()).hexdigest()
            partial = dict(row, evidence=earlier, source={'body_sha256': '4'*64}, prior_candidate=prior)

            def scan(change, old=prior, pinned=True, pinned_peer=True):
                file.write_text(json.dumps(dict(target_sha256=self.mod.TARGET_SHA256, records=[dict(item, **change)])))
                pin = hashlib.sha256(file.read_bytes()).hexdigest() if pinned else '0'*64
                db = dict(schema_version=1, windows=[dict(row, prior_candidate=old)], evidence_sha256={name: pin, earlier: peer_pin if pinned_peer else '0'*64})
                (root / 'research/byte-windows.json').write_text(json.dumps(db))
                return self.mod.load_occupied_intervals()

            self.assertFalse(scan({}))
            self.assertFalse(scan({}, old=partial))
            self.assertTrue(scan({}, old=partial, pinned_peer=False))
            self.assertTrue(scan({}, old=dict(partial, end=49)))
            self.assertTrue(scan({}, old=dict(partial, prior_candidate=dict(prior, start=17))))
            self.assertTrue(scan({}, pinned=False))
            self.assertTrue(scan({}, old=dict(prior, id='foreign')))
            for change in (dict(id='foreign'), dict(start=17), dict(end=49),
                           dict(source_sha256='3'*64), dict(sha256='3'*64)):
                self.assertTrue(scan(change))

    def test_disjoint_from_registry_and_peers(self):
        occupied = self.mod.load_occupied_intervals()
        for w in self.census['windows']:
            self.assertFalse(
                self.mod.overlaps_any(occupied, w['start'], w['end']),
                f"overlap at {hex(w['start'])}",
            )
            self.assertIn(w['dependency'], self.mod.DEP_META)
            self.assertEqual(w['component'], 'foundation')
            self.assertTrue(w['relocation_qualified'])
        bw = byte_progress.load_registry(ROOT)
        reg_rows = [w for w in bw['windows'] if w['id'].startswith(self.mod.WINDOW_PREFIX)]
        if reg_rows:
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', self.components)
            rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
            self.assertEqual(
                (len(rows), sum(r['bytes'] for r in rows)),
                (self.census['window_count'], self.census['total_bytes']),
            )
            self.assertTrue(all('dependency' in r for r in rows))
            self.assertTrue(all(r['relocation_qualified'] for r in rows))

    def test_negative_controls_reject_bad_symbols_mutation_and_first_party_leak(self):
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN22hl_node115_ser_w14_lib12exercise_all17h0000000000000000E'))
        self.assertEqual(
            self.mod.classify_symbol('_ZN10serde_json3ser8Compound15serialize_value17h0000000000000000E'),
            'vendored-crates:serde_json',
        )
        self.assertTrue(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs'))
        self.assertFalse(self.mod.is_first_party_location('/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs'))

        bodies = (PACKET / 'bodies.bin').read_bytes()
        w = self.census['windows'][0]
        src = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        masked = set()
        for r in w['relocations']:
            masked.update(range(r['offset'], r['offset'] + r['width']))
        i = next(k for k in range(len(src)) if k not in masked)
        mut = bytearray(src)
        mut[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(mut), src, w['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
